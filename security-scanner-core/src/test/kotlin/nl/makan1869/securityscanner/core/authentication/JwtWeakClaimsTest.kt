package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class JwtWeakClaimsTest {

  private val rule = JwtWeakClaims(Config.empty)

  @Test
  fun `reports tokens built in one chain without expiry`() {
    val code =
        """
        fun a() {
            Jwts.builder().subject("u").signWith(key).compact()
            JWT.create().withSubject("u").sign(algorithm)
            JWTClaimsSet.Builder().subject("u").build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report tokens with expiry or assembled across statements`() {
    val code =
        """
        fun a(b: JwtBuilder) {
            Jwts.builder().subject("u").expiration(date).signWith(key).compact()
            Jwts.builder().setClaims(map).signWith(key).compact()
            Jwts.builder().claim("exp", 1).compact()
            JWT.create().withExpiresAt(date).sign(algorithm)
            JWT.create().withPayload(map).sign(algorithm)
            JWTClaimsSet.Builder().expirationTime(date).build()
            b.subject("u").compact()
            Other.builder().compact()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports excessive clock skew`() {
    val code =
        """
        fun a() {
            Jwts.parser().setAllowedClockSkewSeconds(3600)
            JWT.require(algorithm).acceptLeeway(86400)
            JWT.require(algorithm).acceptExpiresAt(301)
            DefaultJWTClaimsVerifier(null, null).clockSkewSeconds(1000)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `does not report small or non-literal clock skew`() {
    val code =
        """
        fun a(n: Long) {
            JWT.require(algorithm).acceptLeeway(30)
            JWT.require(algorithm).acceptExpiresAt(300)
            JWT.require(algorithm).acceptLeeway(n)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `uses the configured maximum`() {
    val code =
        """
        fun a() { JWT.require(algorithm).acceptLeeway(30) }
        """
            .trimIndent()
    assertThat(
            TestConfig("maxLeewaySeconds" to 10)
                .let { JwtWeakClaims(it) }
                .lint(code, compile = false),
        )
        .hasSize(1)
  }
}
