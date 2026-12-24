package nl.makan1869.securityscanner.rules.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.receiverExpression
import nl.makan1869.securityscanner.internal.receiverName
import nl.makan1869.securityscanner.internal.selectorName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports JSON Web Tokens that are accepted without verifying their signature: jjwt's unsecured
 * parse methods and `SignatureAlgorithm.NONE`, auth0 `JWT.decode` and `Algorithm.none()`, and
 * Nimbus `PlainJWT`. An attacker can forge such tokens with arbitrary claims.
 *
 * Noncompliant:
 * ```kotlin
 * Jwts.parser().build().parseClaimsJwt(token)
 * val decoded = JWT.decode(token)
 * val algorithm = Algorithm.none()
 * ```
 *
 * Compliant:
 * ```kotlin
 * Jwts.parser().verifyWith(key).build().parseSignedClaims(token)
 * val verified = JWT.require(Algorithm.HMAC256(secret)).build().verify(token)
 * ```
 */
class JwtSignatureNotVerified(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "JSON Web Tokens should not be accepted without signature verification.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val sink = sinkOf(expression) ?: return
    report(
        expression,
        "$sink accepts a JWT without verifying its signature; verify the signature with a " +
            "trusted key and an explicit algorithm.",
    )
  }

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val receiver =
        (expression.receiverExpression as? KtNameReferenceExpression)?.getReferencedName()
    val receiverSelector = expression.receiverExpression.selectorName
    if (
        expression.selectorName == "NONE" &&
            (receiver == "SignatureAlgorithm" || receiverSelector == "SignatureAlgorithm")
    ) {
      report(
          expression,
          "SignatureAlgorithm.NONE creates or accepts unsigned JWTs; use a real signature " +
              "algorithm such as HS256 or RS256.",
      )
    }
  }

  private fun sinkOf(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    return when {
      name in UNSECURED_PARSE_METHODS -> "$name()"
      name == "unsecured" && call.receiverExpression != null -> "unsecured()"
      name == "decode" && call.receiverName == "JWT" -> "JWT.decode()"
      name == "none" && call.receiverName == "Algorithm" -> "Algorithm.none()"
      name == "parse" && call.receiverName == PLAIN_JWT -> "PlainJWT.parse()"
      name == PLAIN_JWT -> PLAIN_JWT
      else -> null
    }
  }

  private companion object {
    const val PLAIN_JWT = "PlainJWT"
    val UNSECURED_PARSE_METHODS =
        setOf("parseClaimsJwt", "parseContentJwt", "parseUnsecuredClaims", "parseUnsecuredContent")
  }
}
