package nl.makan1869.securityscanner.rules.authentication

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
}
