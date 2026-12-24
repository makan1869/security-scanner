package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports request handlers of `@RestController` classes (or `@ResponseBody` handlers) that return
 * or write an HTML string interpolating a request parameter without escaping it.
 *
 * Noncompliant:
 * ```kotlin
 * @RestController
 * class GreetingController {
 *   @GetMapping("/hello")
 *   fun hello(@RequestParam name: String) = "<h1>Hello $name</h1>"
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/hello")
 * fun hello(@RequestParam name: String) = "<h1>Hello ${HtmlUtils.htmlEscape(name)}</h1>"
 * ```
 */
class ReflectedXss(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Request input should be escaped in HTML output.") {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    val userInput = function.userInputParameterNames()
    val isHandler =
        function.hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) &&
            function.returnsBody()
    if (!isHandler || userInput.isEmpty()) return
    val outputs =
        listOfNotNull(function.bodyExpression.takeUnless { function.hasBlockBody() }) +
            function.collectDescendantsOfType<KtReturnExpression>().mapNotNull {
              it.returnedExpression
            } +
            function
                .collectDescendantsOfType<KtCallExpression>()
                .filter { it.isOutputSink() }
                .flatMap {
                  it.argumentExpressions
                }
    outputs.firstOrNull { it.isUnescapedHtml(userInput) }?.let { report(it, MESSAGE) }
  }

  private fun KtNamedFunction.returnsBody(): Boolean {
    val owner = getParentOfType<KtClassOrObject>(strict = true)
    return hasAnnotation("ResponseBody") ||
        owner?.hasAnnotation("RestController", "ResponseBody") == true
  }

  private fun KtCallExpression.isOutputSink(): Boolean =
      when (calleeName) {
        "body",
        "ok" -> receiverExpression?.text?.contains("ResponseEntity") == true || receiverName == "ok"
        "write",
        "print",
        "println" -> receiverName == "writer"
        else -> false
      }

  private fun KtExpression.isUnescapedHtml(userInput: Set<String>): Boolean {
    val parts = resolveLocalValue().dynamicStringParts() ?: return false
    return HTML_TAG.containsMatchIn(parts.literal) &&
        parts.dynamic.any { it.referencesAny(userInput) && !it.isCallTo(ESCAPERS) }
  }

  private companion object {
    const val MESSAGE =
        "HTML built from request input without escaping allows reflected XSS; wrap the value " +
            "in HtmlUtils.htmlEscape() or return plain text / use a template engine."
    val HTML_TAG = Regex("<[A-Za-z]")
    val ESCAPERS =
        setOf("htmlEscape", "escapeHtml4", "escapeHtml", "forHtml", "forHtmlContent", "escapeXml")
  }
}
