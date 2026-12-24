package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureCookieTest {

  private val rule = InsecureCookie(Config.empty)

  @Test
  fun `reports ResponseCookie builder`() {
    val code =
        """
        fun a() {
            ResponseCookie.from("a", "b").secure(false).build()
            ResponseCookie.from("a", "b").httpOnly(false).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports Spring Session cookie serializer`() {
    val code =
        """
        fun a(serializer: DefaultCookieSerializer) {
            serializer.setUseSecureCookie(false)
            serializer.setUseHttpOnlyCookie(false)
            serializer.useSecureCookie = false
            serializer.useHttpOnlyCookie = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `names the attribute in the message`() {
    val findings =
        rule.lint("""val c = ResponseCookie.from("a", "b").httpOnly(false)""", compile = false)
    assertThat(findings.single().message).startsWith("[A02:2025]").contains("HttpOnly")
  }

  @Test
  fun `does not report servlet cookie settings that the core rule covers`() {
    val code =
        """
        fun a(cookie: Cookie) {
            cookie.isSecure = false
            cookie.secure = false
            cookie.isHttpOnly = false
            cookie.httpOnly = false
            cookie.setSecure(false)
            cookie.setHttpOnly(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report secure settings or the SPA csrf repository`() {
    val code =
        """
        fun a(http: HttpSecurity, serializer: DefaultCookieSerializer) {
            ResponseCookie.from("a", "b").secure(true).httpOnly(true).build()
            serializer.setUseSecureCookie(true)
            serializer.useHttpOnlyCookie = true
            http.csrf { it.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) }
            val other = Foo()
            other.enabled = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports SameSite None without secure on a ResponseCookie`() {
    val code =
        """
        fun a() {
            ResponseCookie.from("pref", "b").sameSite("None").build()
            ResponseCookie.from("pref", "b").sameSite("None").secure(true).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports serializer SameSite None without secure cookie`() {
    val code =
        """
        fun a(serializer: DefaultCookieSerializer) {
            serializer.setSameSite("None")
        }
        fun b() {
            val serializer = DefaultCookieSerializer()
            serializer.sameSite = "None"
        }
        fun ok() {
            val serializer = DefaultCookieSerializer()
            serializer.sameSite = "None"
            serializer.setUseSecureCookie(true)
        }
        fun ok2() {
            DefaultCookieSerializer().apply { sameSite = "None"; useSecureCookie = true }
        }
        fun other(processor: Rfc6265CookieProcessor) {
            processor.setSameSite("None")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports sensitive cookie names without secure and httpOnly once each`() {
    val code =
        """
        fun a() {
            ResponseCookie.from("SESSION", "b").path("/").build()
        }
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(2)
    assertThat(findings.map { it.message }).anyMatch { it.contains("Secure") }
    assertThat(findings.map { it.message }).anyMatch { it.contains("HttpOnly") }
  }

  @Test
  fun `reports sensitive cookie with SameSite None only once for secure`() {
    val code =
        """
        fun a() {
            ResponseCookie.from("auth", "b").sameSite("None").build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report harmless names or cookies with an attribute set`() {
    val code =
        """
        fun a(name: String, flag: Boolean) {
            ResponseCookie.from("theme", "dark").path("/").build()
            ResponseCookie.from("session", "b").secure(true).build()
            ResponseCookie.from("session", "b").httpOnly(true).build()
            ResponseCookie.from(name, "b").build()
            ResponseCookie.from("session", "b").secure(flag).build()
            ResponseCookie.from("session", "b").path("/")
            ResponseCookie.from("pref", "b").sameSite("Lax").build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
