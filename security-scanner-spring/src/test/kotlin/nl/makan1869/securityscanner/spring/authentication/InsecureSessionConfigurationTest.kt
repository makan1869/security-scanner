package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureSessionConfigurationTest {

  private val rule = InsecureSessionConfiguration(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports logout settings that keep the session`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.logout { it.invalidateHttpSession(false).clearAuthentication(false) }
            http { logout { invalidateHttpSession = false } }
            handler.setInvalidateHttpSession(false)
            handler.isInvalidateHttpSession = false
            handler.setClearAuthentication(false)
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(6)
  }

  @Test
  fun `reports session url rewriting`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.sessionManagement { it.enableSessionUrlRewriting(true) }
            http { sessionManagement { enableSessionUrlRewriting = true } }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(2)
  }

  @Test
  fun `reports insecure remember me cookie`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.rememberMe().useSecureCookie(false)
            http.rememberMe { it.useSecureCookie(false) }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(2)
  }

  @Test
  fun `does not report safe settings or unrelated calls`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.logout { it.invalidateHttpSession(true).clearAuthentication(true) }
            http.sessionManagement { it.enableSessionUrlRewriting(false) }
            http.rememberMe { it.useSecureCookie(true) }
            http.rememberMe { it.useSecureCookie(flag) }
            other.useSecureCookie(false)
            http { rememberMe { useSecureCookie = false } }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
