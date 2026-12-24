package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.quarkus.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports Qute templates with non-constant content: `Qute.fmt(template)` and
 * `engine.parse(template)` with a template that comes from dynamic values or request input. Qute
 * templates can call methods on the objects in their data, so template content that an attacker
 * controls leads to server-side template injection. Load templates from files (`@Location`,
 * `engine.getTemplate(..)`). Alternatively, use constant strings and pass the values as data.
 *
 * Noncompliant:
 * ```kotlin
 * Qute.fmt("<p>Hello $name {user.name}</p>").data("user", user).render()
 * engine.parse(template).render()
 * ```
 *
 * Compliant:
 * ```kotlin
 * Qute.fmt("<p>Hello {name}</p>").data("name", name).render()
 * engine.parse("<p>Hello {name}</p>").data("name", name).render()
 * ```
 */
class QuteTemplateInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build Qute templates from dynamic content.",
    ) {

  @Configuration("regular expression matching the names of Qute engine variables")
  private val engineNames: Regex by config("(?i).*engine") { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (!expression.isTemplateParser()) return
    val template = expression.argument(0) ?: return
    val userInput = expression.userInputParameterNames()
    if (
        template.resolveLocalValue().dynamicStringParts() != null ||
            template.referencesAny(userInput)
    ) {
      report(
          expression,
          "The code builds a Qute template from dynamic content. " +
              "This allows server-side template " +
              "injection. Use a constant template. Pass the values as data.",
      )
    }
  }

  private fun KtCallExpression.isTemplateParser(): Boolean {
    val receiver = receiverName ?: return false
    return when (calleeName) {
      "fmt" -> receiver == "Qute"
      "parse" -> engineNames.matches(receiver)
      else -> false
    }
  }
}
