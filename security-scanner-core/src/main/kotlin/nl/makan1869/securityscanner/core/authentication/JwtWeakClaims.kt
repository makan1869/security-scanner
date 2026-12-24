package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.chainNames
import nl.makan1869.securityscanner.psi.constantLongValue
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.psiUtil.getQualifiedExpressionForSelector

/**
 * Reports JSON Web Tokens that the code issues without an expiry time, and verifiers that accept
 * too much clock skew. The rule examines only token builders that the code writes as one call
 * chain. These are jjwt `Jwts.builder()...compact()`, auth0 `JWT.create()...sign(..)` and Nimbus
 * `JWTClaimsSet.Builder()...build()`. The rule does not report a builder that a variable holds. The
 * rule also reports a literal clock skew that is larger than `maxLeewaySeconds`
 * (`setAllowedClockSkewSeconds`, `clockSkewSeconds`, `acceptLeeway`, `acceptExpiresAt`).
 *
 * A token that never expires stays valid forever after it leaks. Read the OWASP JSON Web Token
 * Cheat Sheet. Always set an expiry time and keep the clock skew small.
 *
 * Noncompliant:
 * ```kotlin
 * val token = Jwts.builder().subject(user).signWith(key).compact()
 * val verifier = JWT.require(algorithm).acceptLeeway(86400).build()
 * ```
 *
 * Compliant:
 * ```kotlin
 * val token = Jwts.builder().subject(user).expiration(expiry).signWith(key).compact()
 * val verifier = JWT.require(algorithm).acceptLeeway(30).build()
 * ```
 */
class JwtWeakClaims(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Make JSON Web Tokens expire. Do not accept a large clock skew.",
    ) {

  @Configuration("Largest accepted literal clock skew in seconds.")
  private val maxLeewaySeconds: Int by config(DEFAULT_MAX_LEEWAY_SECONDS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    if (name in LEEWAY_METHODS) {
      checkLeeway(expression, name)
    } else if (isTokenWithoutExpiry(expression, name)) {
      report(
          expression,
          "This JWT has no expiry time. Set the expiration claim " +
              "(for example expiration(..), withExpiresAt(..) or expirationTime(..)).",
      )
    }
  }

  private fun checkLeeway(call: KtCallExpression, name: String) {
    val seconds = call.argument(0)?.constantLongValue() ?: return
    if (seconds > maxLeewaySeconds) {
      report(
          call,
          "$name($seconds) accepts a clock skew of more than $maxLeewaySeconds seconds. " +
              "Use a smaller value.",
      )
    }
  }

  private fun isTokenWithoutExpiry(call: KtCallExpression, name: String): Boolean {
    val chain = call.chainNames
    val isIssuer =
        when (name) {
          "compact" -> "Jwts" in chain && "builder" in chain
          "sign" -> "JWT" in chain && "create" in chain
          "build" -> "JWTClaimsSet" in chain && "Builder" in chain
          else -> false
        }
    val text = call.getQualifiedExpressionForSelector()?.text
    return isIssuer && text != null && EXPIRY_MARKERS.none { it in text }
  }

  private companion object {
    const val DEFAULT_MAX_LEEWAY_SECONDS = 300
    val LEEWAY_METHODS =
        setOf("setAllowedClockSkewSeconds", "clockSkewSeconds", "acceptLeeway", "acceptExpiresAt")
    val EXPIRY_MARKERS =
        listOf(
            "expiration(",
            "setExpiration(",
            "claims(",
            "setClaims(",
            "addClaims(",
            "\"exp\"",
            "withExpiresAt(",
            "withPayload(",
            "expirationTime(",
        )
  }
}
