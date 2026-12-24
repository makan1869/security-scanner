package nl.makan1869.securityscanner.core.cryptography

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

  @Test
  fun `reports constant seeds`() {
    val code =
        """
        val a = SecureRandom(byteArrayOf(1, 2, 3))
        val b = SecureRandom("seed".toByteArray())
        fun f() {
            val rng = SecureRandom()
            rng.setSeed(42L)
            rng.setSeed(System.currentTimeMillis())
            SecureRandom.getInstance("SHA1PRNG").apply { setSeed(System.nanoTime()) }
        }
        fun g() {
            val secureRandom = SecureRandom()
            secureRandom.setSeed(7)
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(6)
  }

  @Test
  fun `reports Random with a literal seed in a sensitive context`() {
    val code =
        """
        fun newInviteCode() = Random(42).nextInt()
        fun activationToken() = java.util.Random(7).nextLong()
        fun jtiValue() = Random.nextLong()
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `does not report safe seeding`() {
    val code =
        """
        val a = SecureRandom()
        val b = SecureRandom(seedBytes)
        fun f() {
            val rng = SecureRandom()
            rng.setSeed(seedBytes)
            val other = Random(1)
            other.setSeed(42L)
            pickColor(Random(5))
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
