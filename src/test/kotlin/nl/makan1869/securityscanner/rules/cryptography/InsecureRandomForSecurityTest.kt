package nl.makan1869.securityscanner.rules.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureRandomForSecurityTest {

  private val rule = InsecureRandomForSecurity(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports predictable generators in security-sensitive functions`() {
    val code =
        """
        fun generateResetToken() = Random().nextLong().toString()
        fun newSessionId() = Math.random().toString()
        fun nextNonce() = Random.nextInt()
        fun makeSalt() = Random.Default.nextBytes(16)
        fun otp() = ThreadLocalRandom.current().nextInt(100000)
        fun newPassword() = RandomStringUtils.randomAlphanumeric(12)
        fun csrf() = java.util.Random(42).nextInt()
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(7)
  }

  @Test
  fun `reports in sensitive properties and variables`() {
    val code =
        """
        val apiToken = Random.nextLong()
        fun f() {
            val secret = Math.random()
        }
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(2)
    assertThat(findings.first().message).startsWith("[A04:2025]").contains("SecureRandom")
  }

  @Test
  fun `does not report non-security uses or SecureRandom`() {
    val code =
        """
        fun pickColor() = Random.nextInt(5)
        fun shuffleDeck() = Math.random()
        val jitter = ThreadLocalRandom.current().nextInt(10)
        fun generateToken() = SecureRandom().nextLong()
        fun generateSecret(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
        fun nonce() = secureRandom.nextInt()
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `respects a configured name pattern`() {
    val custom =
        InsecureRandomForSecurity(TestConfig("securitySensitiveNamePattern" to "(?i).*pin.*"))
    assertThat(
            custom.lint(
                "fun pin() = Random.nextInt()\nfun token() = Random.nextInt()",
                compile = false,
            ),
        )
        .hasSize(1)
  }
}
