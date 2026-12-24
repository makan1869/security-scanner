package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakKeySizeTest {

  private val rule = WeakKeySize(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports small key sizes`() {
    val code =
        """
        val a = KeyPairGenerator.getInstance("RSA").initialize(1024)
        fun f() {
            val gen = KeyPairGenerator.getInstance("DSA")
            gen.initialize(1024, random)
            KeyPairGenerator.getInstance("DH").apply { initialize(512) }
            KeyPairGenerator.getInstance("EC").also { it.initialize(192) }
            KeyGenerator.getInstance("AES").init(64)
            val spec = RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4)
            val curve = ECGenParameterSpec("secp192r1")
            val curve2 = ECGenParameterSpec("prime192v1")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(8)
  }

  @Test
  fun `does not report adequate sizes or look-alikes`() {
    val code =
        """
        val a = KeyPairGenerator.getInstance("RSA").initialize(2048)
        val b = KeyPairGenerator.getInstance("EC").initialize(256)
        val c = KeyGenerator.getInstance("AES").init(256)
        val d = KeyGenerator.getInstance("AES").init(secureRandom)
        val e = RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4)
        val f = ECGenParameterSpec("secp256r1")
        val g = cipher.init(1, key)
        val h = generator.initialize(1024)
        val i = KeyPairGenerator.getInstance("RSA").initialize(size)
        val j = KeyPairGenerator.getInstance("Ed25519").initialize(100)
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }

  @Test
  fun `respects configured minimums`() {
    val custom = WeakKeySize(TestConfig("minimumRsaBits" to 4096))
    val code = "val a = KeyPairGenerator.getInstance(\"RSA\").initialize(3072)"
    assertThat(custom.lint(code, compile = false)).hasSize(1)
  }
}
