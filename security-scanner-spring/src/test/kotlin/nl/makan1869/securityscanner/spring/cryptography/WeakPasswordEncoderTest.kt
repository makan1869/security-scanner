package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakPasswordEncoderTest {

  private val rule = WeakPasswordEncoder(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports NoOpPasswordEncoder`() {
    assertThat(count("fun e() = NoOpPasswordEncoder.getInstance()")).isEqualTo(1)
  }

  @Test
  fun `reports legacy digest encoders`() {
    val code =
        """
        val a = StandardPasswordEncoder("s")
        val b = Md4PasswordEncoder()
        val c = MessageDigestPasswordEncoder("MD5")
        val d = LdapShaPasswordEncoder()
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `reports withDefaultPasswordEncoder`() {
    assertThat(count("val u = User.withDefaultPasswordEncoder().username(\"a\").build()"))
        .isEqualTo(1)
  }

  @Test
  fun `reports weak delegating encoder ids`() {
    val code =
        """
        val a = "{noop}pw"
        val b = "{MD5}x"
        val c = "{MD4}x"
        val d = "{SHA-1}x"
        val e = "{SHA-256}x"
        val f = "{sha256}x"
        val g = "{ldap}x"
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(7)
  }

  @Test
  fun `reports bcrypt below the minimum strength`() {
    val findings = rule.lint("val e = BCryptPasswordEncoder(4)", compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A04:2025]")
    assertThat(count("val e = BCryptPasswordEncoder(BCryptVersion.\$2A, 8, SecureRandom())"))
        .isEqualTo(1)
  }

  @Test
  fun `respects a configured minimum strength`() {
    val strict = WeakPasswordEncoder(TestConfig("minimumBcryptStrength" to 12))
    assertThat(strict.lint("val e = BCryptPasswordEncoder(11)", compile = false)).hasSize(1)
    assertThat(strict.lint("val e = BCryptPasswordEncoder(12)", compile = false)).isEmpty()
  }

  @Test
  fun `does not report strong encoders`() {
    val code =
        """
        val a = BCryptPasswordEncoder()
        val b = BCryptPasswordEncoder(12)
        val c = PasswordEncoderFactories.createDelegatingPasswordEncoder()
        val d = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_5()
        val e = "{bcrypt}hash"
        val f = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `does not report imports`() {
    val code =
        """
        import org.springframework.security.crypto.password.NoOpPasswordEncoder
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }
}
