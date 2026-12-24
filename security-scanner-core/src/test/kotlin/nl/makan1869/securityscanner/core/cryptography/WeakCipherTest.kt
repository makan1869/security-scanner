package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakCipherTest {

  private val rule = WeakCipher(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports weak algorithms in Cipher getInstance`() {
    val code =
        """
        val a = Cipher.getInstance("DES/CBC/PKCS5Padding")
        val b = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        val c = Cipher.getInstance("TripleDES")
        val d = Cipher.getInstance("RC2")
        val e = Cipher.getInstance("RC4")
        val f = Cipher.getInstance("ARCFOUR")
        val g = Cipher.getInstance("Blowfish")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(7)
  }

  @Test
  fun `reports ECB mode and plain AES`() {
    val code =
        """
        val a = Cipher.getInstance("AES/ECB/PKCS5Padding")
        val b = Cipher.getInstance("AES")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(2)
  }

  @Test
  fun `reports weak KeyGenerator and SecretKeyFactory`() {
    val code =
        """
        val a = KeyGenerator.getInstance("DES")
        val b = SecretKeyFactory.getInstance("DESede")
        val c = SecretKeyFactory.getInstance("PBEWithMD5AndDES")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `does not report Spring Security Crypto encryptors`() {
    val code =
        """
        val a = Encryptors.noOpText()
        val b = Encryptors.queryableText(password, salt)
        val c = queryableText(password, salt)
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports static IVs`() {
    val code =
        """
        val a = IvParameterSpec(ByteArray(16))
        val b = IvParameterSpec("0123456789abcdef".toByteArray())
        val c = IvParameterSpec(byteArrayOf(0, 0, 0, 0))
        val d = GCMParameterSpec(128, ByteArray(12))
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(4)
    assertThat(findings.first().message).startsWith("[A04:2025]")
  }

  @Test
  fun `does not report safe ciphers and random IVs`() {
    val code =
        """
        val a = Cipher.getInstance("AES/GCM/NoPadding")
        val b = Cipher.getInstance("AES/CBC/PKCS5Padding")
        val c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        val d = Cipher.getInstance(transformation)
        val e = KeyGenerator.getInstance("AES")
        val f = Encryptors.delux(password, salt)
        val g = IvParameterSpec(iv)
        val h = IvParameterSpec(ByteArray(16).also { SecureRandom().nextBytes(it) })
        val i = IvParameterSpec(ByteArray(16) { random.nextInt().toByte() })
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports RSA without OAEP`() {
    val code =
        """
        val a = Cipher.getInstance("RSA")
        val b = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        val c = Cipher.getInstance("RSA/ECB/NoPadding")
        val d = Cipher.getInstance("RSA/None/NoPadding")
        val e = Cipher.getInstance("RSA/NONE/PKCS1Padding")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `does not report RSA with OAEP or signatures`() {
    val code =
        """
        val a = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        val b = Cipher.getInstance("RSA/ECB/OAEPPadding")
        val c = Signature.getInstance("SHA256withRSA")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
