package nl.makan1869.securityscanner.spring.authentication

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
 * Reports an authentication provider that reveals which user names exist. The setting
 * `hideUserNotFoundExceptions` of `DaoAuthenticationProvider` and
 * `AbstractUserDetailsAuthenticationProvider` is `true` by default. Then an unknown user and a
 * wrong password give the same `BadCredentialsException`. If the setting is `false`, an attacker
 * can find valid user names. Do not set it to `false`. Use one generic error message for all failed
 * logins. See the OWASP Authentication Cheat Sheet and the Forgot Password Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * provider.setHideUserNotFoundExceptions(false)
 * provider.isHideUserNotFoundExceptions = false
 * ```
 *
 * Compliant:
 * ```kotlin
 * provider.setHideUserNotFoundExceptions(true)
 * ```
 */
class UserEnumerationEnabled(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Authentication providers must hide user-not-found exceptions.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (
        expression.calleeName == SETTER &&
            expression.argumentExpressions.singleOrNull()?.isBooleanLiteral(false) == true
    ) {
      report(expression, MESSAGE)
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
    if (name in PROPERTIES && expression.right?.isBooleanLiteral(false) == true) {
      report(expression, MESSAGE)
    }
  }

  private companion object {
    const val SETTER = "setHideUserNotFoundExceptions"
    val PROPERTIES = setOf("hideUserNotFoundExceptions", "isHideUserNotFoundExceptions")
    const val MESSAGE =
        "The provider shows which user names exist. Set hideUserNotFoundExceptions to true."
  }
}
