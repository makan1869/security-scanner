package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class JwtSignatureNotVerifiedTest {

  private val rule = JwtSignatureNotVerified(Config.empty)

  @Test
  fun `reports jjwt unsecured parse methods`() {
    val code =
        """
        fun f() {
            Jwts.parser().build().parseClaimsJwt(token)
            Jwts.parser().build().parseUnsecuredClaims(token)
            Jwts.parser().build().parseUnsecuredContent(token)
            Jwts.parser().unsecured().build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports SignatureAlgorithm NONE`() {
    val code =
        """
        fun f() = Jwts.builder().signWith(SignatureAlgorithm.NONE).compact()
        val a = io.jsonwebtoken.SignatureAlgorithm.NONE
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports auth0 decode and none algorithm`() {
    val code =
        """
        fun f() {
            val jwt = JWT.decode(token)
            val alg = Algorithm.none()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports Nimbus plain JWT`() {
    val code =
        """
        fun f() {
            PlainJWT.parse(token)
            PlainJWT(claims)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report verified parsing`() {
    val code =
        """
        fun f() {
            Jwts.parser().verifyWith(key).build().parseSignedClaims(token)
            JWT.require(Algorithm.HMAC256(secret)).build().verify(token)
            SignedJWT.parse(token)
            SignatureAlgorithm.HS256
            Base64.decode(token)
            list.none()
            Json.decode(token)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports Nimbus parse with claims read and no verification`() {
    val code =
        """
        fun a(token: String) = SignedJWT.parse(token).jwtClaimsSet.subject
        fun b(token: String) = JWTParser.parse(token).getJWTClaimsSet()
        fun c(token: String): String {
            val jwt = SignedJWT.parse(token)
            return jwt.payload.toString()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report Nimbus parse that is verified`() {
    val code =
        """
        fun a(token: String, verifier: JWSVerifier): Boolean {
            val jwt = SignedJWT.parse(token)
            return jwt.verify(verifier) && jwt.jwtClaimsSet.subject != null
        }
        fun b(token: String) = processor.process(SignedJWT.parse(token), null).subject
        fun c(token: String) = SignedJWT.parse(token).header
        fun d(token: String) = Other.parse(token).jwtClaimsSet
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
