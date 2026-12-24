package nl.makan1869.securityscanner.core.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureCookieTest {

  private val rule = InsecureCookie(Config.empty)

  @Test
  fun `reports servlet cookie flags set to false`() {
    val code =
        """
        fun a(cookie: Cookie) {
            cookie.isSecure = false
            cookie.isHttpOnly = false
            cookie.setSecure(false)
            cookie.setHttpOnly(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports property style without is prefix and in apply`() {
    val code =
        """
        fun a() {
            val c = Cookie("a", "b").apply { secure = false }
            c.httpOnly = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report Spring only cookie settings`() {
    val code =
        """
        fun a(serializer: DefaultCookieSerializer) {
            ResponseCookie.from("a", "b").secure(false).build()
            ResponseCookie.from("a", "b").httpOnly(false).build()
            serializer.setUseSecureCookie(false)
            serializer.setUseHttpOnlyCookie(false)
            serializer.useSecureCookie = false
            serializer.useHttpOnlyCookie = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `names the attribute in the message`() {
    val code =
        """
        fun a(cookie: Cookie) {
            cookie.isHttpOnly = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report secure cookies`() {
    val code =
        """
        fun a(cookie: Cookie) {
            cookie.isSecure = true
            cookie.setHttpOnly(true)
            cookie.path = "/"
            val other = Foo()
            other.enabled = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
