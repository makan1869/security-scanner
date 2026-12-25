package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingFunction
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports JSON Web Tokens that the code accepts without a signature check. The rule reports the
 * unsecured parse methods of jjwt and `SignatureAlgorithm.NONE`. It also reports auth0 `JWT.decode`
 * and `Algorithm.none()`, and Nimbus `PlainJWT`. The rule reports Nimbus `SignedJWT.parse` and
 * `JWTParser.parse` when the same function reads the claims and does not verify the token. That is,
 * the function has no `verify(`, `.process(`, `JWSVerifier` or `DefaultJWTProcessor`. An attacker
 * can forge such tokens with any claims.
 *
 * Read the OWASP JSON Web Token Cheat Sheet. Always verify the signature with a trusted key.
 *
 * Noncompliant:
 * ```kotlin
 * Jwts.parser().build().parseClaimsJwt(token)
 * val decoded = JWT.decode(token)
 * val algorithm = Algorithm.none()
 * val subject = SignedJWT.parse(token).jwtClaimsSet.subject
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
        "Do not accept JSON Web Tokens without a signature check.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (isUnverifiedNimbusParse(expression)) {
      report(
          expression,
          "The code reads the claims of this parsed JWT but does not verify the signature. " +
              "Verify the signature with a JWSVerifier or a JWTProcessor.",
      )
      return
    }
    val sink = sinkOf(expression) ?: return
    report(
        expression,
        "$sink accepts a JWT without a signature check. Verify the signature with a " +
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
          "SignatureAlgorithm.NONE creates or accepts unsigned JWTs. Use a real signature " +
              "algorithm, for example HS256 or RS256.",
      )
    }
  }

  private fun isUnverifiedNimbusParse(call: KtCallExpression): Boolean {
    val function = call.enclosingFunction
    val isParse = call.calleeName == "parse" && call.receiverName in NIMBUS_PARSERS
    if (!isParse || function == null) return false
    val text = function.text
    return CLAIM_READS.any { it in text } && VERIFICATION.none { it in text }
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
    val NIMBUS_PARSERS = setOf("SignedJWT", "JWTParser")
    val CLAIM_READS = listOf("jwtClaimsSet", "getJWTClaimsSet(", "payload")
    val VERIFICATION = listOf("verify(", ".process(", "JWSVerifier", "DefaultJWTProcessor")
    const val PLAIN_JWT = "PlainJWT"
    val UNSECURED_PARSE_METHODS =
        setOf("parseClaimsJwt", "parseContentJwt", "parseUnsecuredClaims", "parseUnsecuredContent")
  }
}
