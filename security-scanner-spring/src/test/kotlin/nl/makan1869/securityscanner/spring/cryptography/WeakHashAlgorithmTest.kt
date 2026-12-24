package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakHashAlgorithmTest {

  private val rule = WeakHashAlgorithm(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports Spring DigestUtils MD5 helpers`() {
    val code =
        """
        val a = DigestUtils.md5Digest(bytes)
        val b = DigestUtils.md5DigestAsHex(bytes)
        val c = DigestUtils.appendMd5DigestAsHex(stream, sb)
        val d = md5DigestAsHex(bytes)
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(4)
    assertThat(findings.first().message).startsWith("[A04:2025]")
  }

  @Test
  fun `does not report plain JVM patterns`() {
    val code =
        """
        val a = MessageDigest.getInstance("MD5")
        val b = DigestUtils.md5Hex(text)
        val c = DigestUtils.sha1(bytes)
        val d = Hashing.md5()
        val e = Mac.getInstance("HmacMD5")
        val f = md5Hex(text)
        val g = other.md5DigestAsHex(bytes)
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }
}
