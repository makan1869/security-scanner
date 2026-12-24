package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSourceParts
import nl.makan1869.securityscanner.psi.importsAnyOf
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.unwrapConstructorCall
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports template engines that receive a template source built from dynamic strings. The rule
 * knows FreeMarker, Velocity, Handlebars, Pebble and Jinjava. It reports a call only when the file
 * imports the library. Input in a template source can run code on the server. Load templates by
 * name, and pass user data in the model. See the OWASP Server Side Template Injection Prevention
 * Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val template = Template("t", StringReader("Hello $name"), cfg)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val template = cfg.getTemplate("hello.ftl")
 * template.process(mapOf("name" to name), writer)
 * ```
 */
class TemplateInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Template sources should not be built from input.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val engine = dynamicTemplateEngine(expression) ?: return
    report(
        expression,
        "A $engine template source is built from dynamic values. This allows template " +
            "injection and can run code on the server. Load the template by name and pass " +
            "user data in the model.",
    )
  }

  private fun dynamicTemplateEngine(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    return SINKS.firstOrNull { it.matches(call, name) }?.engine
  }

  private class Sink(
      val engine: String,
      val pkg: String,
      val methods: Set<String>,
      val argumentIndex: Int,
      val receiver: Regex? = null,
  ) {
    fun matches(call: KtCallExpression, name: String): Boolean =
        name in methods &&
            call.importsAnyOf(*pkg.split(",").toTypedArray()) &&
            (receiver == null || call.receiverName?.let(receiver::matches) == true) &&
            call.argument(argumentIndex)?.isDynamicSource() == true
  }

  private companion object {
    val SINKS =
        listOf(
            Sink("FreeMarker", "freemarker", setOf("Template", "putTemplate"), 1),
            Sink(
                "Velocity",
                "org.apache.velocity",
                setOf("evaluate"),
                3,
                Regex("(?i).*velocity.*"),
            ),
            Sink("Handlebars", "com.github.jknack.handlebars", setOf("compileInline"), 0),
            Sink(
                "Pebble",
                "io.pebbletemplates,com.mitchellbosecke.pebble",
                setOf("getLiteralTemplate"),
                0,
            ),
            Sink("Jinjava", "com.hubspot.jinjava", setOf("render", "renderForResult"), 0),
        )

    fun KtExpression.isDynamicSource(): Boolean {
      val inner = resolveLocalValue().unwrapConstructorCall(setOf("StringReader"))
      return inner.dynamicSourceParts() != null
    }
  }
}
