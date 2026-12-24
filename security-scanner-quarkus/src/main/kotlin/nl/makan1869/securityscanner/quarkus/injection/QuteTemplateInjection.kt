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
 * Reports Qute templates whose content is not constant: `Qute.fmt(template)` and
 * `engine.parse(template)` with a template that is built from dynamic values or that comes from
 * request input. Qute templates can call methods on the objects in their data, so attacker
 * controlled template content leads to server-side template injection. Load templates from files
 * (`@Location`, `engine.getTemplate(..)`) or use constant strings and pass the values as data.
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
        "Qute templates should not be built from dynamic content.",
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
          "A Qute template is built from dynamic content; this allows server-side template " +
              "injection. Use a constant template and pass the values as data.",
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
