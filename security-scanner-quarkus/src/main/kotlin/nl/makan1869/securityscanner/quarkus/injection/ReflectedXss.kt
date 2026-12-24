package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.quarkus.isRequestHandler
import nl.makan1869.securityscanner.quarkus.userInputParameterNames
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Reports request handlers that produce HTML (`@Produces("text/html")`) and return or write an HTML
 * string with unescaped request input. It also reports `RawString` of Qute when it wraps request
 * input. `RawString` bypasses the automatic HTML escaping of Qute.
 *
 * Noncompliant:
 * ```kotlin
 * @GET
 * @Produces(MediaType.TEXT_HTML)
 * fun hello(@QueryParam("name") name: String) = "<h1>Hello $name</h1>"
 *
 * @GET
 * fun page(@RestQuery q: String) = Templates.page(RawString(q))
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GET
 * @Produces(MediaType.TEXT_HTML)
 * fun hello(@QueryParam("name") name: String) = "<h1>Hello ${Encode.forHtml(name)}</h1>"
 * ```
 */
class ReflectedXss(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Escape request input in HTML output.") {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.isRequestHandler()) return
    val userInput = function.userInputParameterNames()
    if (userInput.isEmpty()) return
    if (function.producesHtml()) {
      val outputs =
          listOfNotNull(function.bodyExpression.takeUnless { function.hasBlockBody() }) +
              function.collectDescendantsOfType<KtReturnExpression>().mapNotNull {
                it.returnedExpression
              } +
              function
                  .collectDescendantsOfType<KtCallExpression> { it.calleeName in OUTPUT_CALLS }
                  .flatMap { it.argumentExpressions }
      outputs.filter { it.isUnescapedHtml(userInput) }.forEach { report(it, HTML_MESSAGE) }
    }
    function
        .collectDescendantsOfType<KtCallExpression> { it.calleeName == "RawString" }
        .filter { call ->
          call.argumentExpressions.any { it.referencesAny(userInput) && !it.isCallTo(ESCAPERS) }
        }
        .forEach { report(it, RAW_MESSAGE) }
  }

  private fun KtNamedFunction.producesHtml(): Boolean =
      declaresHtml() || containingClassOrObject?.declaresHtml() == true

  private fun KtAnnotated.declaresHtml(): Boolean = annotationEntries.any { entry ->
    entry.shortName?.asString() in setOf("Produces", "Route") &&
        HTML_TYPE.containsMatchIn(entry.text)
  }

  private fun KtExpression.isUnescapedHtml(userInput: Set<String>): Boolean {
    val parts = resolveLocalValue().dynamicStringParts() ?: return false
    return HTML_TAG.containsMatchIn(parts.literal) &&
        parts.dynamic.any { it.referencesAny(userInput) && !it.isCallTo(ESCAPERS) }
  }

  private companion object {
    const val HTML_MESSAGE =
        "HTML built from request input without escaping allows reflected XSS. Escape the value " +
            "(for example with Encode.forHtml()). Alternatively, use a Qute template."
    const val RAW_MESSAGE =
        "RawString disables Qute's HTML escaping for request input and allows reflected XSS. " +
            "Remove RawString. Alternatively, escape the value first."
    val OUTPUT_CALLS = setOf("ok", "entity", "end")
    val HTML_TYPE = Regex("TEXT_HTML|text/html", RegexOption.IGNORE_CASE)
    val HTML_TAG = Regex("<[A-Za-z]")
    val ESCAPERS =
        setOf(
            "htmlEscape",
            "escapeHtml4",
            "escapeHtml",
            "forHtml",
            "forHtmlContent",
            "forHtmlAttribute",
            "escapeXml",
        )
  }
}
