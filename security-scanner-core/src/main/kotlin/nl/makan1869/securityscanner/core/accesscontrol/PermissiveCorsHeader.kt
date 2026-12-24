package nl.makan1869.securityscanner.core.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtArrayAccessExpression
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtPostfixExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports CORS headers that the code sets by hand and that allow every origin. The rule reports
 * `Access-Control-Allow-Origin` with the value `"*"` or `"null"`. It also reports a value that is
 * the `Origin` header of the same request, because this allows every origin too. The message is
 * stronger when the same function sets `Access-Control-Allow-Credentials` to `"true"`.
 *
 * Compare the origin with a fixed list of trusted origins. Set the header only when the origin is
 * in the list. The Spring rule `CorsAllowsAnyOrigin` covers the Spring `CorsConfiguration` API. See
 * the OWASP CORS Security Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * response.setHeader("Access-Control-Allow-Origin", "*")
 * response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"))
 * ```
 *
 * Compliant:
 * ```kotlin
 * if (origin in trustedOrigins) {
 *   response.setHeader("Access-Control-Allow-Origin", origin)
 * }
 * ```
 */
class PermissiveCorsHeader(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Do not let CORS headers allow every origin.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName !in SETTERS) return
    val name = expression.argument(0)
    val value = expression.argument(1)
    if (name != null && value != null && name.isHeader(ALLOW_ORIGIN)) {
      check(expression, value)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val target = expression.left as? KtArrayAccessExpression ?: return
    val value = expression.right ?: return
    if (
        expression.operationToken == KtTokens.EQ &&
            target.indexExpressions.firstOrNull()?.isHeader(ALLOW_ORIGIN) == true
    ) {
      check(expression, value)
    }
  }

  private fun check(element: KtExpression, value: KtExpression) {
    val text = value.constantStringValue()
    val reason =
        when {
          text == "*" || text == "null" -> "allows every origin"
          value.isOriginRead() -> "reflects the Origin header of the request"
          else -> return
        }
    val credentials = element.setsCredentials()
    val base = "Access-Control-Allow-Origin $reason."
    report(
        element,
        if (credentials) {
          "$base The function also allows credentials. Then any website can read private " +
              "responses. Compare the origin with a list of trusted origins."
        } else {
          "$base Compare the origin with a list of trusted origins."
        },
    )
  }

  private fun KtExpression.setsCredentials(): Boolean {
    val scope = getParentOfType<KtNamedFunction>(strict = true) ?: return false
    val calls =
        scope.collectDescendantsOfType<KtCallExpression> {
          it.calleeName in SETTERS &&
              it.argument(0)?.isHeader(ALLOW_CREDENTIALS) == true &&
              it.argument(1)?.constantStringValue().equals("true", ignoreCase = true)
        }
    val assignments =
        scope.collectDescendantsOfType<KtBinaryExpression> {
          val target = it.left as? KtArrayAccessExpression
          it.operationToken == KtTokens.EQ &&
              target?.indexExpressions?.firstOrNull()?.isHeader(ALLOW_CREDENTIALS) == true &&
              it.right?.constantStringValue().equals("true", ignoreCase = true)
        }
    return calls.isNotEmpty() || assignments.isNotEmpty()
  }

  // `true` for the literal header name or a constant such as
  // `HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN`.
  private fun KtExpression.isHeader(header: String): Boolean {
    val literal = constantStringValue()
    val constantName =
        (unwrapParentheses() as? KtNameReferenceExpression)?.getReferencedName()
            ?: (unwrapParentheses() as? KtQualifiedExpression)?.selectorName
    return literal != null && literal.equals(header, ignoreCase = true) ||
        constantName != null &&
            constantName.first().isUpperCase() &&
            constantName.replace("_", "").equals(header.replace("-", ""), ignoreCase = true)
  }

  // `true` if the value is the `Origin` header read from the request.
  private fun KtExpression.isOriginRead(): Boolean =
      when (val expression = unwrapParentheses()) {
        is KtPostfixExpression -> expression.baseExpression?.isOriginRead() == true
        is KtBinaryExpression ->
            expression.operationToken == KtTokens.ELVIS && expression.left?.isOriginRead() == true
        is KtArrayAccessExpression ->
            expression.indexExpressions.firstOrNull()?.isHeader(ORIGIN) == true
        is KtQualifiedExpression ->
            (expression.selectorExpression as? KtCallExpression)?.readsOrigin() == true ||
                expression.selectorName == "ORIGIN"
        is KtCallExpression -> expression.readsOrigin()
        else -> false
      }

  private fun KtCallExpression.readsOrigin(): Boolean =
      calleeName in HEADER_READERS && argument(0)?.isHeader(ORIGIN) == true

  private companion object {
    const val ALLOW_ORIGIN = "Access-Control-Allow-Origin"
    const val ALLOW_CREDENTIALS = "Access-Control-Allow-Credentials"
    const val ORIGIN = "Origin"
    val SETTERS =
        setOf("setHeader", "addHeader", "header", "putHeader", "putSingle", "add", "set", "append")
    val HEADER_READERS =
        setOf("getHeader", "header", "get", "getFirst", "getFirstHeader", "getHeaderString")
  }
}
