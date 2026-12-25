package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingLambdaCall
import nl.makan1869.securityscanner.psi.isConstantString
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports a remember-me key that is a string literal. The key signs the remember-me cookie. Anyone
 * who knows it can forge cookies for any user. Load the key from externalized configuration or a
 * secret store.
 *
 * Noncompliant:
 * ```kotlin
 * http.rememberMe().key("my-secret-key")
 * http.rememberMe { it.key("my-secret-key") }
 * http { rememberMe { key = "my-secret-key" } }
 * TokenBasedRememberMeServices("my-secret-key", userDetailsService)
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.rememberMe { it.key(properties.rememberMeKey) }
 * ```
 */
class HardcodedRememberMeKey(config: Config) :
    SecurityRule(config, OwaspCategory.A07, "Do not hardcode remember-me keys.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val configuresKey =
        when (expression.calleeName) {
          KEY -> expression.isInRememberMe()
          in KEY_CONSTRUCTORS -> true
          else -> false
        }
    if (configuresKey && expression.argument(0, KEY)?.isConstantString() == true) {
      reportHardcoded(expression)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val target = expression.left as? KtNameReferenceExpression
    val assignsKey = expression.operationToken == KtTokens.EQ && target?.getReferencedName() == KEY
    if (assignsKey && expression.right?.isConstantString() == true && expression.isInRememberMe()) {
      reportHardcoded(expression)
    }
  }

  private fun KtExpression.isInRememberMe(): Boolean =
      (this as? KtCallExpression)?.receiverName == REMEMBER_ME ||
          enclosingLambdaCall?.calleeName == REMEMBER_ME

  private fun reportHardcoded(element: KtElement) {
    report(
        element,
        "The remember-me key is hardcoded. " +
            "Load it from externalized configuration or a secret store.",
    )
  }

  private companion object {
    const val KEY = "key"
    const val REMEMBER_ME = "rememberMe"
    val KEY_CONSTRUCTORS =
        setOf(
            "TokenBasedRememberMeServices",
            "PersistentTokenBasedRememberMeServices",
            "RememberMeAuthenticationProvider",
        )
  }
}
