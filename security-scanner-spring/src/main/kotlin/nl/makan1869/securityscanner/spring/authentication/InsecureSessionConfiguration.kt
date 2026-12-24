package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingLambdaCallName
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports Spring Security session settings that weaken session management.
 *
 * The rule reports a logout that keeps the HTTP session (`invalidateHttpSession(false)`) or the
 * authentication (`clearAuthentication(false)`). Then the session stays valid after logout. The
 * rule reports `enableSessionUrlRewriting(true)`. This setting puts the session id in URLs. Logs,
 * referrers and browser history can then leak the id. The rule reports `useSecureCookie(false)` on
 * a remember-me configuration. Use the defaults for these settings. See the OWASP Session
 * Management Cheat Sheet.
 *
 * Property assignments of `useSecureCookie` are reported by the `InsecureCookie` rule.
 *
 * Noncompliant:
 * ```kotlin
 * http.logout { it.invalidateHttpSession(false).clearAuthentication(false) }
 * http { logout { invalidateHttpSession = false } }
 * http.sessionManagement { it.enableSessionUrlRewriting(true) }
 * http.rememberMe { it.useSecureCookie(false) }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.logout { it.invalidateHttpSession(true).clearAuthentication(true) }
 * http.rememberMe { it.useSecureCookie(true) }
 * ```
 */
class InsecureSessionConfiguration(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Session management settings must not weaken session security.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val argument = expression.argumentExpressions.singleOrNull() ?: return
    val message =
        when {
          name in INVALIDATE_NAMES && argument.isBooleanLiteral(false) -> LOGOUT_SESSION
          name in CLEAR_NAMES && argument.isBooleanLiteral(false) -> LOGOUT_AUTHENTICATION
          name in URL_REWRITING_NAMES && argument.isBooleanLiteral(true) -> URL_REWRITING
          name == USE_SECURE_COOKIE &&
              argument.isBooleanLiteral(false) &&
              isRememberMe(expression) -> REMEMBER_ME_COOKIE
          else -> null
        }
    if (message != null) report(expression, message)
  }

  private fun isRememberMe(call: KtCallExpression) =
      call.receiverName == REMEMBER_ME || call.enclosingLambdaCallName == REMEMBER_ME

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name =
        when (val left = expression.left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        }
    val right = expression.right ?: return
    val message =
        when {
          name in INVALIDATE_PROPERTIES && right.isBooleanLiteral(false) -> LOGOUT_SESSION
          name in CLEAR_PROPERTIES && right.isBooleanLiteral(false) -> LOGOUT_AUTHENTICATION
          name == URL_REWRITING_PROPERTY && right.isBooleanLiteral(true) -> URL_REWRITING
          else -> null
        }
    if (message != null) report(expression, message)
  }

  private companion object {
    const val USE_SECURE_COOKIE = "useSecureCookie"
    const val REMEMBER_ME = "rememberMe"
    const val URL_REWRITING_PROPERTY = "enableSessionUrlRewriting"
    val INVALIDATE_NAMES = setOf("invalidateHttpSession", "setInvalidateHttpSession")
    val INVALIDATE_PROPERTIES = setOf("invalidateHttpSession", "isInvalidateHttpSession")
    val CLEAR_NAMES = setOf("clearAuthentication", "setClearAuthentication")
    val CLEAR_PROPERTIES = setOf("clearAuthentication", "isClearAuthentication")
    val URL_REWRITING_NAMES = setOf(URL_REWRITING_PROPERTY, "setEnableSessionUrlRewriting")
    const val LOGOUT_SESSION =
        "Logout keeps the HTTP session valid. Do not disable invalidateHttpSession."
    const val LOGOUT_AUTHENTICATION =
        "Logout keeps the authentication. Do not disable clearAuthentication."
    const val URL_REWRITING = "Session URL rewriting puts the session id in URLs. Do not enable it."
    const val REMEMBER_ME_COOKIE =
        "The remember-me cookie has no Secure attribute. Set useSecureCookie to true."
  }
}
