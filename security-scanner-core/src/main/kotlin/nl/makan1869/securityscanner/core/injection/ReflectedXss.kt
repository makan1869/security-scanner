package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports request data that a servlet writes into an HTML response without encoding. The rule
 * examines functions with an `HttpServletRequest` parameter. It reports a value from
 * `getParameter`, `getHeader`, `getQueryString` or `getPathInfo`. The value must be part of a
 * string with an HTML tag. The string must go to the response writer. An attacker can inject a
 * script into the page.
 *
 * Encode the value for HTML, for example with `Encode.forHtml`. See the OWASP Cross Site Scripting
 * Prevention Cheat Sheet. The Spring and Quarkus rule sets cover Spring and Quarkus handlers.
 *
 * Noncompliant:
 * ```kotlin
 * response.writer.println("<p>Hello $name</p>")
 * ```
 *
 * Compliant:
 * ```kotlin
 * response.writer.println("<p>Hello " + Encode.forHtml(name) + "</p>")
 * ```
 */
class ReflectedXss(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Encode request data before you put it into an HTML response.",
    ) {

  @Configuration("simple names of functions that encode a value for HTML")
  private val encoders: List<String> by
      config(
          listOf(
              "forHtml",
              "forHtmlContent",
              "forHtmlAttribute",
              "forHtmlUnquotedAttribute",
              "escapeHtml4",
              "escapeHtml3",
              "escapeHtml",
              "htmlEscape",
              "encodeForHTML",
              "encodeForHTMLAttribute",
              "clean",
          ),
      )

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val function = expression.getParentOfType<KtNamedFunction>(strict = true)
    val requests = function?.let(::requestNames).orEmpty()
    val isWrite =
        function != null &&
            requests.isNotEmpty() &&
            expression.calleeName in WRITE_METHODS &&
            isWriterCall(expression, function)
    if (
        isWrite &&
            !hasSafeContentType(function!!) &&
            writesRequestDataIntoHtml(expression, function, requests)
    ) {
      report(
          expression,
          "The code writes request data into an HTML response without encoding. This allows " +
              "cross-site scripting. Encode the value for HTML, for example with Encode.forHtml.",
      )
    }
  }

  private fun writesRequestDataIntoHtml(
      call: KtCallExpression,
      function: KtNamedFunction,
      requests: Set<String>,
  ): Boolean {
    val first = call.argument(0)
    val template = first?.constantStringValue()
    val parts = first?.resolveLocalValue()?.dynamicStringParts()
    return when {
      first == null -> false
      call.calleeName == "format" || call.calleeName == "printf" ->
          template != null &&
              HTML_TAG.containsMatchIn(template) &&
              call.argumentExpressions.drop(1).any { isTainted(it, function, requests) }
      else ->
          parts != null &&
              HTML_TAG.containsMatchIn(parts.literal) &&
              parts.dynamic.any { isTainted(it, function, requests) }
    }
  }

  private fun isWriterCall(call: KtCallExpression, function: KtNamedFunction): Boolean {
    val receiver = call.receiverName
    return receiver == "writer" ||
        receiver == "getWriter" ||
        receiver != null &&
            function
                .collectDescendantsOfType<KtProperty> { it.isLocal && it.name == receiver }
                .any { property ->
                  val initializer = property.initializer?.unwrapParentheses()
                  initializer?.selectorName == "writer" ||
                      (initializer as? KtCallExpression)?.calleeName == "getWriter"
                }
  }

  private fun requestNames(function: KtNamedFunction): Set<String> {
    val typed =
        function.valueParameters
            .filter {
              it.typeReference?.text?.removeSuffix("?")?.substringAfterLast('.') ==
                  "HttpServletRequest"
            }
            .mapNotNull { it.name }
    return typed.toSet()
  }

  private fun isTainted(
      part: KtExpression,
      function: KtNamedFunction,
      requests: Set<String>,
  ): Boolean {
    val encoderNames = encoders.toSet()
    fun KtExpression.hasEncoder(): Boolean =
        this is KtCallExpression && calleeName in encoderNames ||
            collectDescendantsOfType<KtCallExpression> { it.calleeName in encoderNames }
                .isNotEmpty()
    val expression = part.unwrapParentheses()
    val source =
        if (expression is KtNameReferenceExpression) {
          function
              .collectDescendantsOfType<KtProperty> {
                it.isLocal && it.name == expression.getReferencedName()
              }
              .singleOrNull()
              ?.initializer
        } else {
          expression
        }
    return source != null && !source.hasEncoder() && source.readsRequestData(requests)
  }

  private fun hasSafeContentType(function: KtNamedFunction): Boolean {
    val assigned =
        function.collectDescendantsOfType<KtBinaryExpression> {
          it.operationReference.text == "=" && it.left?.text?.endsWith("contentType") == true
        }
    val called =
        function.collectDescendantsOfType<KtCallExpression> { it.calleeName == "setContentType" }
    val values =
        assigned.mapNotNull { it.right?.constantStringValue() } +
            called.mapNotNull { it.argument(0)?.constantStringValue() }
    return values.any { value -> SAFE_CONTENT_TYPES.any { value.startsWith(it) } }
  }

  private companion object {
    val WRITE_METHODS = setOf("print", "println", "write", "append", "format", "printf")
    val HTML_TAG = Regex("<[A-Za-z]")
    val SAFE_CONTENT_TYPES = listOf("text/plain", "application/json")
    val REQUEST_METHODS = setOf("getParameter", "getHeader", "getQueryString", "getPathInfo")
    val REQUEST_PROPERTIES = setOf("queryString", "pathInfo")

    fun KtExpression.readsRequestData(requests: Set<String>): Boolean =
        this is KtDotQualifiedExpression && isRequestRead(requests) ||
            collectDescendantsOfType<KtDotQualifiedExpression> { it.isRequestRead(requests) }
                .isNotEmpty()

    fun KtDotQualifiedExpression.isRequestRead(requests: Set<String>): Boolean {
      val receiver = receiverExpression.unwrapParentheses()
      if (receiver !is KtNameReferenceExpression || receiver.getReferencedName() !in requests) {
        return false
      }
      return selectorName in REQUEST_METHODS || selectorName in REQUEST_PROPERTIES
    }
  }
}
