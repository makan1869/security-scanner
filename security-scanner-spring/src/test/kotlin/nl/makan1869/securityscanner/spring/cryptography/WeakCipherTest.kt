package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakCipherTest {

  private val rule = WeakCipher(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports weak Spring Security Crypto encryptors`() {
    val code =
        """
        val a = Encryptors.noOpText()
        val b = Encryptors.queryableText(password, salt)
        val c = queryableText(password, salt)
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(3)
    assertThat(findings.first().message).startsWith("[A04:2025]")
  }

  @Test
  fun `does not report strong encryptors or plain JVM ciphers`() {
    val code =
        """
        val a = Encryptors.delux(password, salt)
        val b = Encryptors.stronger(password, salt)
        val c = Cipher.getInstance("DES")
        val d = Cipher.getInstance("AES")
        val e = IvParameterSpec(ByteArray(16))
        val f = other.noOpText()
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }
}
