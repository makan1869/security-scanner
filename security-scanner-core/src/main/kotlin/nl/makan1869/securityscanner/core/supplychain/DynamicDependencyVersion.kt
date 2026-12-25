package nl.makan1869.securityscanner.core.supplychain

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.enclosingLambdaCallName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports Gradle dependencies with a dynamic version: `+`, `1.+`, `latest.release`,
 * `latest.integration`, `latest.milestone` or a range such as `[1.0,2.0)`. A dynamic version makes
 * the build impossible to reproduce. A bad new release can enter the build without review. Use an
 * exact version. Change the version only when you decide to. Use dependency locking or a version
 * catalog.
 *
 * The rule also checks plugin versions: `id("x") version "+"` and `.version("1.+")`. It checks
 * resolution strategies: `force("g:a:+")`, `eachDependency { useVersion("+") }`,
 * `useTarget("g:a:+")` and `substitute(...).using(module("g:a:+"))`.
 *
 * The option `reportSnapshots` also reports `-SNAPSHOT` versions in dependency coordinates.
 *
 * The rule never reports versions from a version catalog, a variable or a string template.
 *
 * See the OWASP Vulnerable Dependency Management and Software Supply Chain Security cheat sheets.
 *
 * Noncompliant:
 * ```kotlin
 * dependencies {
 *   implementation("org.springframework.boot:spring-boot-starter-web:3.+")
 *   testImplementation(platform("org.junit:junit-bom:latest.release"))
 *   implementation("com.example:lib") { version { strictly("[1.0,2.0)") } }
 * }
 * plugins { id("org.example.plugin") version "1.+" }
 * configurations.all { resolutionStrategy { force("org.example:lib:+") } }
 * ```
 *
 * Compliant:
 * ```kotlin
 * dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.4.1") }
 * plugins { id("org.example.plugin") version "1.2.3" }
 * ```
 */
class DynamicDependencyVersion(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A03,
        "Use a fixed version, not a dynamic one, for dependencies.",
    ) {

  @Configuration("names of the Gradle dependency configurations whose declarations the rule checks")
  private val configurations: List<String> by config(DEFAULT_CONFIGURATIONS)

  @Configuration("Also report -SNAPSHOT versions in dependency coordinates.")
  private val reportSnapshots: Boolean by config(false)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val versions =
        when {
          name in configurations -> declaredVersions(expression)
          name in VERSION_CONSTRAINTS && expression.enclosingLambdaCallName == VERSION ->
              expression.argumentExpressions.mapNotNull { it.constantStringValue() }
          else -> resolutionVersions(name, expression)
        }
    versions.forEach { checkVersion(expression, it, snapshots = name in configurations) }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationReference.getReferencedName() != VERSION) return
    val version = expression.right?.constantStringValue() ?: return
    val inPlugins = expression.parents.any { (it as? KtCallExpression)?.calleeName == PLUGINS }
    if (inPlugins) checkVersion(expression, version, snapshots = false)
  }

  private fun resolutionVersions(name: String, call: KtCallExpression): List<String> =
      when {
        name == VERSION && call.isInsideCall(PLUGINS) && call.hasReceiver() ->
            listOfNotNull(call.argument(0, VERSION)?.constantStringValue())
        name == "force" && call.isInResolutionStrategy() ->
            call.argumentExpressions.flatMap(::coordinateVersions)
        name == "useVersion" && call.isInsideCall(EACH_DEPENDENCY) ->
            listOfNotNull(call.argument(0)?.constantStringValue())
        name == "useTarget" && call.isInResolutionStrategy() ->
            call.argumentExpressions.flatMap(::coordinateVersions)
        name == "module" && call.isSubstitutionTarget() ->
            call.argumentExpressions.flatMap(::coordinateVersions)
        else -> emptyList()
      }

  private fun checkVersion(element: KtExpression, version: String, snapshots: Boolean) {
    if (isDynamic(version)) {
      report(
          element,
          "The version '$version' is dynamic. Use an exact version.",
      )
    } else if (reportSnapshots && snapshots && version.endsWith("-SNAPSHOT")) {
      report(
          element,
          "The version '$version' is a snapshot. Use a released version.",
      )
    }
  }

  private fun KtCallExpression.isInsideCall(name: String): Boolean = parents.any {
    (it as? KtCallExpression)?.calleeName == name
  }

  private fun KtCallExpression.hasReceiver(): Boolean = parent is KtDotQualifiedExpression

  private fun KtCallExpression.isInResolutionStrategy(): Boolean {
    if (isInsideCall("resolutionStrategy") || isInsideCall(EACH_DEPENDENCY)) return true
    val receiver = (parent as? KtDotQualifiedExpression)?.receiverExpression
    return receiver?.text?.endsWith("resolutionStrategy") == true
  }

  private fun KtCallExpression.isSubstitutionTarget(): Boolean {
    val using =
        parents.firstOrNull { it is KtCallExpression && it.calleeName in SUBSTITUTION_TARGETS }
            as? KtCallExpression ?: return false
    val receiver = (using.parent as? KtDotQualifiedExpression)?.receiverExpression
    return receiver?.text?.contains("substitute") == true
  }

  private fun declaredVersions(call: KtCallExpression): List<String> {
    val named =
        call.valueArguments
            .filter { it.getArgumentName()?.asName?.asString() == VERSION }
            .mapNotNull { it.getArgumentExpression()?.constantStringValue() }
    return named + call.argumentExpressions.flatMap(::coordinateVersions)
  }

  private fun coordinateVersions(argument: KtExpression): List<String> {
    val expression = argument.unwrapParentheses()
    if (expression is KtCallExpression && expression.calleeName in PLATFORM_CALLS) {
      return expression.argumentExpressions.flatMap(::coordinateVersions)
    }
    val parts = expression.constantStringValue()?.split(':').orEmpty()
    return parts.drop(2).take(1).map { it.substringBefore('@') }
  }

  private fun isDynamic(version: String): Boolean =
      version == "+" || version.endsWith(".+") || LATEST.matches(version) || RANGE.matches(version)

  private companion object {
    val DEFAULT_CONFIGURATIONS: List<String> =
        listOf(
            "implementation",
            "api",
            "compileOnly",
            "runtimeOnly",
            "testImplementation",
            "testRuntimeOnly",
            "annotationProcessor",
            "kapt",
            "ksp",
            "classpath",
            "developmentOnly",
        )
    const val VERSION = "version"
    const val PLUGINS = "plugins"
    const val EACH_DEPENDENCY = "eachDependency"
    val SUBSTITUTION_TARGETS: Set<String> = setOf("using", "with")
    val PLATFORM_CALLS: Set<String> = setOf("platform", "enforcedPlatform")
    val VERSION_CONSTRAINTS: Set<String> = setOf("strictly", "require", "prefer")
    val LATEST = Regex("""latest\.(release|integration|milestone)""")
    val RANGE = Regex("""[\[(][^,]*,[^,]*[\])]""")
  }
}
