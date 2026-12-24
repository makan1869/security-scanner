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

  @Test
  fun `reports SameSite None without Secure`() {
    val code =
        """
        fun a(cookie: Cookie) {
            cookie.setAttribute("SameSite", "None")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report SameSite None with Secure or other values`() {
    val code =
        """
        fun a(cookie: Cookie, other: Cookie) {
            cookie.setAttribute("SameSite", "None")
            cookie.isSecure = true
            other.setAttribute("SameSite", "Lax")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports session cookie added without Secure and HttpOnly`() {
    val code =
        """
        import jakarta.servlet.http.Cookie
        fun a(response: HttpServletResponse) {
            val c = Cookie("JSESSIONID", "x")
            response.addCookie(c)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports session cookie missing only HttpOnly`() {
    val code =
        """
        import jakarta.servlet.http.Cookie
        fun a(response: HttpServletResponse) {
            val c = Cookie("auth", "x")
            c.isSecure = true
            response.addCookie(c)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report configured, unrelated or unimported cookies`() {
    val code =
        """
        import jakarta.servlet.http.Cookie
        fun a(response: HttpServletResponse) {
            val c = Cookie("session", "x").apply { isSecure = true; isHttpOnly = true }
            response.addCookie(c)
            val d = Cookie("theme", "dark")
            response.addCookie(d)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report session cookies without a servlet import`() {
    val code =
        """
        fun a(response: HttpServletResponse) {
            val c = Cookie("session", "x")
            response.addCookie(c)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
