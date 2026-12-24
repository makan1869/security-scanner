package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSourceParts
import nl.makan1869.securityscanner.psi.importsAnyOf
import nl.makan1869.securityscanner.psi.receiverCreatedBy
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports XPath expressions that the code builds from dynamic strings. The rule examines the first
 * argument of `evaluate`, `compile`, `selectNodes` and similar methods. It reports only in files
 * that import an XPath library, or when the receiver is an XPath object. An attacker can change the
 * meaning of the query with input such as `' or '1'='1`. Use a variable resolver and `$var`
 * placeholders. See the OWASP XPath Injection Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * xpath.evaluate("//user[@name='$name']", document)
 * ```
 *
 * Compliant:
 * ```kotlin
 * xpath.setXPathVariableResolver(resolver)
 * xpath.evaluate("//user[@name=$name]", document)
 * ```
 */
class XPathInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Do not build XPath expressions from input.") {

  @Configuration("simple names of methods that take an XPath expression as first argument")
  private val sinkMethods: List<String> by
      config(
          listOf(
              "evaluate",
              "evaluateExpression",
              "compile",
              "selectNodes",
              "selectSingleNode",
              "valueOf",
          ),
      )

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val receiver = expression.receiverName
    if (name !in sinkMethods || receiver == null) return
    val dynamic = expression.argument(0)?.dynamicSourceParts() != null
    if (dynamic && isXPathReceiver(expression, receiver)) {
      report(
          expression,
          "'$name' receives an XPath expression built from dynamic values. This allows XPath " +
              "injection. Use setXPathVariableResolver and a \$var placeholder in the expression.",
      )
    }
  }

  private fun isXPathReceiver(call: KtCallExpression, receiver: String): Boolean =
      when {
        receiver in LOOK_ALIKE_RECEIVERS -> false
        XPATH_NAME.matches(receiver) -> true
        call.receiverCreatedBy(setOf("newXPath")) -> true
        else -> call.importsAnyOf(*XPATH_PACKAGES)
      }

  private companion object {
    val XPATH_NAME = Regex("(?i).*xpath.*")
    val XPATH_PACKAGES =
        arrayOf("javax.xml.xpath", "jakarta.xml.xpath", "org.dom4j", "org.jdom2.xpath")
    val LOOK_ALIKE_RECEIVERS =
        setOf(
            "Pattern",
            "Regex",
            "String",
            "Integer",
            "Long",
            "Double",
            "Float",
            "Boolean",
            "Short",
            "Byte",
            "Character",
            "BigDecimal",
            "BigInteger",
            "Optional",
            "Objects",
        )
  }
}
