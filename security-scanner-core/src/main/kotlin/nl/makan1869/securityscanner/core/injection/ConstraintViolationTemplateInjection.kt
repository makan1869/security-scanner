package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSourceParts
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports Bean Validation message templates built from dynamic strings. Hibernate Validator
 * evaluates Expression Language in these templates. Input in a template can run code on the server.
 * Use a constant template with a parameter, or escape the value first. See the OWASP Injection
 * Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * context.buildConstraintViolationWithTemplate("Invalid value: $value").addConstraintViolation()
 * ```
 *
 * Compliant:
 * ```kotlin
 * context.buildConstraintViolationWithTemplate("Invalid value").addConstraintViolation()
 * context.buildConstraintViolationWithTemplate("Invalid: " + escapeEL(value))
 * ```
 */
class ConstraintViolationTemplateInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Constraint violation templates should not be built from input.",
    ) {

  @Configuration("simple names of functions that escape a value for a message template")
  private val escapers: List<String> by config(listOf("escapeEL", "escapeMessageParameter"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName != "buildConstraintViolationWithTemplate") return
    val escaperNames = escapers.toSet()
    val parts = expression.argument(0)?.dynamicSourceParts() ?: return
    if (parts.dynamic.any { !it.resolveLocalValue().isCallTo(escaperNames) }) {
      report(
          expression,
          "The constraint violation template is built from dynamic values. Hibernate " +
              "Validator evaluates Expression Language in it, so this allows code injection. " +
              "Use a constant template, or escape the value with escapeEL.",
      )
    }
  }
}
