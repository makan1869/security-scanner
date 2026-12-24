package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakHashAlgorithmTest {

  private val rule = WeakHashAlgorithm(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports weak MessageDigest algorithms case-insensitively`() {
    val code =
        """
        val a = MessageDigest.getInstance("MD5")
        val b = MessageDigest.getInstance("md2")
        val c = MessageDigest.getInstance("SHA-1")
        val d = MessageDigest.getInstance("sha1")
        val e = java.security.MessageDigest.getInstance("SHA")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `does not report Spring-only DigestUtils methods`() {
    val code =
        """
        val a = DigestUtils.md5Digest(bytes)
        val b = DigestUtils.md5DigestAsHex(bytes)
        val c = DigestUtils.appendMd5DigestAsHex(stream, sb)
        val d = md5DigestAsHex(bytes)
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports commons codec DigestUtils`() {
    val code =
        """
        val a = DigestUtils.md5(bytes)
        val b = DigestUtils.md5Hex(text)
        val c = DigestUtils.sha1(bytes)
        val d = DigestUtils.sha1Hex(text)
        val e = DigestUtils.sha(bytes)
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `reports imported DigestUtils functions`() {
    assertThat(count("val a = md5Hex(bytes)\nval b = sha1Hex(text)")).isEqualTo(2)
  }

  @Test
  fun `reports Guava hashing and HmacMD5`() {
    val code =
        """
        val a = Hashing.md5()
        val b = Hashing.sha1()
        val c = Mac.getInstance("HmacMD5")
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(3)
    assertThat(findings.first().message).startsWith("[A04:2025]")
  }

  @Test
  fun `does not report strong algorithms or unrelated calls`() {
    val code =
        """
        val a = MessageDigest.getInstance("SHA-256")
        val b = MessageDigest.getInstance("SHA-512")
        val c = MessageDigest.getInstance(algorithm)
        val d = DigestUtils.sha256Hex(text)
        val e = Hashing.sha256()
        val f = Mac.getInstance("HmacSHA256")
        val g = md5(text)
        val h = other.md5Hex(text)
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }
}
