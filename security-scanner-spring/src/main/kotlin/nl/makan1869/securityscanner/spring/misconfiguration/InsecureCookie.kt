package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports Spring cookies explicitly created without the `Secure` or `HttpOnly` attribute: the
 * `ResponseCookie` builder calls `.secure(false)` and `.httpOnly(false)`, and Spring Session's
 * `DefaultCookieSerializer` (`setUseSecureCookie(false)`, `useSecureCookie = false`,
 * `setUseHttpOnlyCookie(false)`, `useHttpOnlyCookie = false`). The SPA-oriented
 * `CookieCsrfTokenRepository.withHttpOnlyFalse()` is not reported. Servlet `Cookie` setters are
 * covered by the `InsecureCookie` rule of the core rule set.
 *
 * Noncompliant:
 * ```kotlin
 * ResponseCookie.from("session", id).secure(false).build()
 * ResponseCookie.from("session", id).httpOnly(false).build()
 * serializer.setUseSecureCookie(false)
 * serializer.useHttpOnlyCookie = false
 * ```
 *
 * Compliant:
 * ```kotlin
 * ResponseCookie.from("session", id).secure(true).httpOnly(true).build()
 * ```
 */
class InsecureCookie(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Cookies should be created with the Secure and HttpOnly attributes.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val attribute = expression.calleeName?.let { CALLS[it] }
    val argument = expression.argumentExpressions.singleOrNull()
    if (attribute != null && argument?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name =
        when (val left = expression.left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        }
    val attribute = name?.let { PROPERTIES[it] }
    if (attribute != null && expression.right?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  private fun message(attribute: String) =
      "Cookie without the $attribute attribute; " +
          "set $attribute to true (or remove the override, Spring defaults are safe)."

  private companion object {
    const val SECURE = "Secure"
    const val HTTP_ONLY = "HttpOnly"
    val CALLS: Map<String, String> =
        mapOf(
            "secure" to SECURE,
            "setUseSecureCookie" to SECURE,
            "httpOnly" to HTTP_ONLY,
            "setUseHttpOnlyCookie" to HTTP_ONLY,
        )
    val PROPERTIES: Map<String, String> =
        mapOf("useSecureCookie" to SECURE, "useHttpOnlyCookie" to HTTP_ONLY)
  }
}
