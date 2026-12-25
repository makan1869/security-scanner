package nl.makan1869.securityscanner.architecture

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.Rule
import dev.detekt.api.config
import dev.detekt.psi.absolutePath
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtImportDirective
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Modules may depend only on the shared module. Every rule module depends on
 * `security-scanner-core` and on nothing else. `security-scanner-core` depends on no other module.
 * Only aggregator modules (`security-scanner-all`) may depend on everything.
 *
 * A dependency between two rule modules would load the rule set of the other module for every user.
 * The reason is that detekt registers all rule set providers on the plugin classpath.
 *
 * The rule checks the `project(":...")` and `projects.xxx` dependencies in the `build.gradle.kts`
 * of a module. It also checks the imports of the package of another module in its sources.
 *
 * Noncompliant:
 * ```kotlin
 * // security-scanner-spring/build.gradle.kts
 * dependencies { implementation(project(":security-scanner-quarkus")) }
 *
 * // security-scanner-spring/src/main/kotlin/...
 * import nl.makan1869.securityscanner.quarkus.QuarkusResources
 * ```
 *
 * Compliant:
 * ```kotlin
 * // security-scanner-spring/build.gradle.kts
 * dependencies { implementation(project(":security-scanner-core")) }
 * ```
 */
class ModuleDependency(config: Config) :
    Rule(config, "Modules may depend only on the shared core module.") {

  @Configuration("Names of the modules (directories) that the rule checks.")
  private val modules: List<String> by
      config(
          listOf(
              "security-scanner-core",
              "security-scanner-spring",
              "security-scanner-quarkus",
              "security-scanner-all",
          ),
      )

  @Configuration("The module every other module may depend on.")
  private val sharedModule: String by config("security-scanner-core")

  @Configuration("Modules that may depend on every other module.")
  private val aggregatorModules: List<String> by config(listOf("security-scanner-all"))

  @Configuration(
      "Base package. A module's own package is the base package plus the last part of its name.",
  )
  private val basePackage: String by config("nl.makan1869.securityscanner")

  private var currentModule: String? = null
  private var inBuildScript = false

  override fun visit(root: KtFile) {
    val segments = root.absolutePath().map { it.toString() }
    currentModule = segments.lastOrNull { it in modules }
    inBuildScript = root.name == BUILD_SCRIPT
    if (currentModule != null) super.visit(root)
  }

  override fun visitImportDirective(importDirective: KtImportDirective) {
    super.visitImportDirective(importDirective)
    val segment =
        importDirective.importedFqName
            ?.asString()
            ?.takeIf { it.startsWith("$basePackage.") }
            ?.removePrefix("$basePackage.")
            ?.substringBefore('.')
    modules
        .firstOrNull { segment != null && packageOf(it) == segment }
        ?.let { checkDependency(importDirective, it, "imports from") }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val isProjectCall =
        inBuildScript &&
            (expression.calleeExpression as? KtNameReferenceExpression)?.getReferencedName() ==
                "project"
    val path =
        (expression.valueArguments.singleOrNull()?.getArgumentExpression()
                as? KtStringTemplateExpression)
            ?.takeIf { isProjectCall && !it.hasInterpolation() }
            ?.entries
            ?.joinToString("") { it.text }
    path
        ?.removePrefix(":")
        ?.takeIf { it in modules }
        ?.let { checkDependency(expression, it, "depends on") }
  }

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val accessor =
        (expression.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()?.takeIf {
          inBuildScript && expression.receiverExpression.text == "projects"
        }
    modules
        .firstOrNull { accessor != null && accessorOf(it) == accessor }
        ?.let { checkDependency(expression, it, "depends on") }
  }

  private fun checkDependency(element: KtElement, target: String, verb: String) {
    val module = currentModule
    val allowed =
        module == null ||
            target == module ||
            module in aggregatorModules ||
            target == sharedModule && module != sharedModule
    if (!allowed) {
      val hint =
          if (module == sharedModule) {
            "Do not depend on other modules"
          } else {
            "Depend only on $sharedModule"
          }
      report(Finding(Entity.from(element), "Module '$module' $verb '$target'. $hint."))
    }
  }

  private fun packageOf(module: String): String = module.substringAfterLast('-')

  private fun accessorOf(module: String): String =
      module
          .split('-')
          .mapIndexed { index, part ->
            if (index == 0) part else part.replaceFirstChar { it.uppercaseChar() }
          }
          .joinToString("")

  private companion object {
    const val BUILD_SCRIPT = "build.gradle.kts"
  }
}
