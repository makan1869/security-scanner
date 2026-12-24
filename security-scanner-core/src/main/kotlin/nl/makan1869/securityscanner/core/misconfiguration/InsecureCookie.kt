package nl.makan1869.securityscanner.core.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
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
 * Reports cookies explicitly created without the `Secure` or `HttpOnly` attribute: servlet `Cookie`
 * (`isSecure = false`, `setHttpOnly(false)`), Spring's `ResponseCookie` (`.secure(false)`,
 * `.httpOnly(false)`) and Spring Session's `DefaultCookieSerializer` (`setUseSecureCookie(false)`,
 * `useHttpOnlyCookie = false`). `HttpOnly` protects against theft by script, `Secure` keeps the
 * cookie off plain HTTP. `CookieCsrfTokenRepository.withHttpOnlyFalse()` is intended for
 * single-page applications and is not reported.
 *
 * Noncompliant:
 * ```kotlin
 * val cookie = Cookie("session", id)
 * cookie.isSecure = false
 * cookie.setHttpOnly(false)
 * ResponseCookie.from("session", id).secure(false).build()
 * serializer.setUseSecureCookie(false)
 * ```
 *
 * Compliant:
 * ```kotlin
 * cookie.isSecure = true
 * cookie.isHttpOnly = true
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
    val attribute = expression.calleeName?.let { ATTRIBUTES[normalize(it)] }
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
    val attribute = name?.let { ATTRIBUTES[normalize(it)] }
    if (attribute != null && expression.right?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  private fun normalize(name: String) = name.removePrefix("set").removePrefix("is").lowercase()

  private fun message(attribute: String) =
      "Cookie without the $attribute attribute; " +
          "set $attribute to true (or remove the override, Spring defaults are safe)."

  private companion object {
    val ATTRIBUTES: Map<String, String> =
        mapOf(
            "secure" to "Secure",
            "usesecurecookie" to "Secure",
            "httponly" to "HttpOnly",
            "usehttponlycookie" to "HttpOnly",
        )
  }
}
