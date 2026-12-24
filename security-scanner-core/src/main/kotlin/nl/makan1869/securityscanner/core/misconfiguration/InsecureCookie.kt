package nl.makan1869.securityscanner.core.misconfiguration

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
 * Reports servlet `Cookie`s (`jakarta.servlet.http` or `javax.servlet.http`) explicitly created
 * without the `Secure` or `HttpOnly` attribute: `isSecure = false`, `secure = false`,
 * `setSecure(false)`, `isHttpOnly = false`, `httpOnly = false` and `setHttpOnly(false)`. `HttpOnly`
 * protects against theft by script, `Secure` keeps the cookie off plain HTTP. Spring's
 * `ResponseCookie` builder and Spring Session are covered by the `InsecureCookie` rule of the
 * Spring rule set.
 *
 * Noncompliant:
 * ```kotlin
 * val cookie = Cookie("session", id)
 * cookie.isSecure = false
 * cookie.setHttpOnly(false)
 * ```
 *
 * Compliant:
 * ```kotlin
 * cookie.isSecure = true
 * cookie.isHttpOnly = true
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
    val attribute = expression.calleeName?.let { SETTERS[it] }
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
      "Cookie without the $attribute attribute; set $attribute to true."

  private companion object {
    const val SECURE = "Secure"
    const val HTTP_ONLY = "HttpOnly"
    val SETTERS: Map<String, String> = mapOf("setSecure" to SECURE, "setHttpOnly" to HTTP_ONLY)
    val PROPERTIES: Map<String, String> =
        mapOf(
            "isSecure" to SECURE,
            "secure" to SECURE,
            "isHttpOnly" to HTTP_ONLY,
            "httpOnly" to HTTP_ONLY,
        )
  }
}
