package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class NonConstantTimeComparisonTest {

  private val rule = NonConstantTimeComparison(Config.empty)

  @Test
  fun `reports comparisons with computed MAC values`() {
    val code =
        """
        fun a(mac: Mac, body: ByteArray, header: String, bytes: ByteArray) {
            val raw = mac.doFinal(body)
            val hex = Hex.encodeHexString(raw)
            if (hex == header) return
            if (hex != header) return
            if (header.equals(hex)) return
            if (raw.contentEquals(bytes)) return
            if (Arrays.equals(raw, bytes)) return
            if (Base64.getEncoder().encodeToString(mac.doFinal(body)) == header) return
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(6)
  }

  @Test
  fun `reports digest and HmacUtils values`() {
    val code =
        """
        fun a(body: ByteArray, header: String) {
            val d = MessageDigest.getInstance("SHA-256").digest(body)
            val h = HmacUtils.hmacSha256Hex(key, body)
            if (h == header) return
            if (d.contentEquals(other)) return
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports signature-like names when the function computes a MAC`() {
    val code =
        """
        fun a(mac: Mac, body: ByteArray, signature: String, expectedSig: String) {
            mac.doFinal(body)
            if (signature == expectedSig) return
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report constant time, literal, null or unrelated comparisons`() {
    val code =
        """
        fun a(mac: Mac, body: ByteArray, header: ByteArray, name: String) {
            val raw = mac.doFinal(body)
            if (MessageDigest.isEqual(raw, header)) return
            if (raw == null) return
            if (raw.size == header.size) return
            if (name == "x") return
        }
        fun b(password: String, stored: String, signature: String, other: String) {
            if (password == stored) return
            if (signature == other) return
        }
        fun c(cipher: Cipher, data: ByteArray, expected: ByteArray) {
            val out = cipher.doFinal(data)
            if (out.contentEquals(expected)) return
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
