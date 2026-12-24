package nl.makan1869.securityscanner.quarkus.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakPasswordStorageTest {

  private val rule = WeakPasswordStorage(Config.empty)

  @Test
  fun `reports clear password type`() {
    val code =
        """
        class User {
            @Password(PasswordType.CLEAR)
            var password: String = ""
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports named clear password type`() {
    val code =
        """
        class User {
            @Password(value = PasswordType.CLEAR)
            var password: String = ""
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports low bcrypt iteration count`() {
    val code =
        """
        fun a(p: String) {
            BcryptUtil.bcryptHash(p, 4)
            BcryptUtil.bcryptHash(p, iterationCount = 9)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report default or MCF password`() {
    val code =
        """
        class User {
            @Password
            var a: String = ""
            @Password(PasswordType.MCF)
            var b: String = ""
            @Password(value = PasswordType.CUSTOM, provider = P::class)
            var c: String = ""
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report sufficient or unknown iteration count`() {
    val code =
        """
        fun a(p: String, n: Int) {
            BcryptUtil.bcryptHash(p)
            BcryptUtil.bcryptHash(p, 10)
            BcryptUtil.bcryptHash(p, 12)
            BcryptUtil.bcryptHash(p, n)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `respects configured minimum`() {
    val configured = WeakPasswordStorage(TestConfig("minimumIterationCount" to 12))
    val code = "fun a(p: String) = BcryptUtil.bcryptHash(p, 11)"
    assertThat(configured.lint(code, compile = false)).hasSize(1)
  }
}
