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
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports Gradle dependencies declared with a dynamic version: `+`, `1.+`, `latest.release`,
 * `latest.integration`, `latest.milestone` or a version range such as `[1.0,2.0)`. Dynamic versions
 * make builds non-reproducible and let a malicious or broken new release enter the build without
 * review. Pin an exact version and update it deliberately (use dependency locking or a version
 * catalog).
 *
 * Noncompliant:
 * ```kotlin
 * dependencies {
 *   implementation("org.springframework.boot:spring-boot-starter-web:3.+")
 *   testImplementation(platform("org.junit:junit-bom:latest.release"))
 *   implementation("com.example:lib") { version { strictly("[1.0,2.0)") } }
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.4.1") }
 * ```
 */
class DynamicDependencyVersion(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A03,
        "Dependencies should use a fixed version, not a dynamic one.",
    ) {

  @Configuration("names of the Gradle dependency configurations whose declarations are checked")
  private val configurations: List<String> by config(DEFAULT_CONFIGURATIONS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val versions =
        when {
          name in configurations -> declaredVersions(expression)
          name in VERSION_CONSTRAINTS && expression.enclosingLambdaCallName == "version" ->
              expression.argumentExpressions.mapNotNull { it.constantStringValue() }
          else -> emptyList()
        }
    versions.filter(::isDynamic).forEach { version ->
      report(
          expression,
          "Dynamic version '$version' makes the build non-reproducible and unreviewed; " +
              "pin an exact version.",
      )
    }
  }

  private fun declaredVersions(call: KtCallExpression): List<String> {
    val named =
        call.valueArguments
            .filter { it.getArgumentName()?.asName?.asString() == "version" }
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
    val PLATFORM_CALLS: Set<String> = setOf("platform", "enforcedPlatform")
    val VERSION_CONSTRAINTS: Set<String> = setOf("strictly", "require", "prefer")
    val LATEST = Regex("""latest\.(release|integration|milestone)""")
    val RANGE = Regex("""[\[(][^,]*,[^,]*[\])]""")
  }
}
