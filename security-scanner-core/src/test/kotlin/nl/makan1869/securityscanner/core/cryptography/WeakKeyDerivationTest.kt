package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakKeyDerivationTest {

  private val rule = WeakKeyDerivation(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports few iterations`() {
    val code =
        """
        val a = PBEKeySpec(password, salt, 10000, 256)
        val b = PBEKeySpec(password, salt, 599999, 256)
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(2)
  }

  @Test
  fun `reports literal salts`() {
    val code =
        """
        val a = PBEKeySpec(password, "salty".toByteArray(), 600000, 256)
        val b = PBEKeySpec(password, byteArrayOf(1, 2, 3, 4), 600000, 256)
        val c = PBEParameterSpec(ByteArray(8), 600000)
        fun f() {
            val salt = ByteArray(16)
            val spec = PBEKeySpec(password, salt, 600000, 256)
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `reports BCrypt static salt and low cost`() {
    val code =
        """
        val a = BCrypt.hashpw(password, "abcdefghijklmnopqrstuu")
        val b = BCrypt.gensalt(4)
        val c = BCrypt.gensalt(9)
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `does not report safe usage`() {
    val code =
        """
        val a = PBEKeySpec(password, salt, 600000, 256)
        val b = PBEKeySpec(password, salt, iterations, 256)
        val c = BCrypt.hashpw(password, BCrypt.gensalt(12))
        val d = BCrypt.hashpw(password, storedHash)
        val e = BCrypt.gensalt(10)
        val f = PBEParameterSpec(saltBytes, 600000)
        fun g() {
            val salt = ByteArray(16)
            SecureRandom().nextBytes(salt)
            val spec = PBEKeySpec(password, salt, 600000, 256)
            val other = PBEKeySpec(password, ByteArray(16).also { random.nextBytes(it) }, 600000, 256)
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }

  @Test
  fun `respects configured minimums`() {
    val custom = WeakKeyDerivation(TestConfig("minimumIterations" to 1000))
    val code = "val a = PBEKeySpec(password, salt, 5000, 256)"
    assertThat(custom.lint(code, compile = false)).isEmpty()
  }
}
