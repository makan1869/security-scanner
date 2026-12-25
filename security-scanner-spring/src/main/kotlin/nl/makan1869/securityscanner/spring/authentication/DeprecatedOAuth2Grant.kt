package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports the OAuth2 grant types `password` and `implicit`. The OAuth 2.0 Security Best Current
 * Practice and OAuth 2.1 remove both grants. The password grant gives user credentials to the
 * client. The implicit grant puts access tokens in the browser URL.
 *
 * The rule reports `AuthorizationGrantType.PASSWORD` and `AuthorizationGrantType.IMPLICIT`. It
 * reports the literal strings `"password"` and `"implicit"` in `authorizationGrantType(..)`,
 * `AuthorizationGrantType(..)` and `authorizedGrantTypes(..)`. Use the authorization code grant
 * with PKCE instead. See the OWASP OAuth 2.0 Protocol Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val registration = ClientRegistration.withRegistrationId("a")
 *     .authorizationGrantType(AuthorizationGrantType.PASSWORD)
 *     .build()
 * val client = RegisteredClient.withId("b").authorizationGrantType(AuthorizationGrantType.IMPLICIT)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val registration = ClientRegistration.withRegistrationId("a")
 *     .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
 *     .build()
 * ```
 */
class DeprecatedOAuth2Grant(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Do not use the OAuth2 password and implicit grants.",
    ) {

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val grant = (expression.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
    val receiver = expression.receiverExpression
    val receiverName =
        (receiver as? KtNameReferenceExpression)?.getReferencedName() ?: receiver.selectorName
    if (receiverName == GRANT_TYPE && grant in DEPRECATED_CONSTANTS) {
      report(expression, message(grant.orEmpty().lowercase()))
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName !in GRANT_CALLS) return
    expression.argumentExpressions
        .mapNotNull { it.constantStringValue() }
        .firstOrNull { it.lowercase() in DEPRECATED_NAMES }
        ?.let { report(expression, message(it.lowercase())) }
  }

  private fun message(grant: String) =
      "The OAuth2 $grant grant is deprecated and unsafe. " +
          "Use the authorization code grant with PKCE."

  private companion object {
    const val GRANT_TYPE = "AuthorizationGrantType"
    val DEPRECATED_CONSTANTS = setOf("PASSWORD", "IMPLICIT")
    val DEPRECATED_NAMES = setOf("password", "implicit")
    val GRANT_CALLS = setOf("authorizationGrantType", GRANT_TYPE, "authorizedGrantTypes")
  }
}
