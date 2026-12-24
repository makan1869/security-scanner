package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WebSecurityIgnoringTest {

  private val rule = WebSecurityIgnoring(Config.empty)

  @Test
  fun `reports ignoring in a WebSecurityCustomizer`() {
    val code =
        """
        fun customizer() = WebSecurityCustomizer { web -> web.ignoring().requestMatchers("/public/**") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports ignoring via it`() {
    val code =
        """
        fun customizer() = WebSecurityCustomizer { it.ignoring().requestMatchers("/x") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports legacy configure(web) override`() {
    val code =
        """
        class Config {
            override fun configure(web: WebSecurity) {
                web.ignoring().antMatchers("/static/**")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports a typed parameter with another name`() {
    val code =
        """
        fun configure(ws: WebSecurity) {
            ws.ignoring().antMatchers("/static/**")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report unrelated ignoring calls`() {
    val code =
        """
        fun a(list: Foo, http: HttpSecurity) {
            list.ignoring()
            ignoring()
            http.csrf { it.ignoringRequestMatchers("/webhook") }
            http.authorizeHttpRequests { it.requestMatchers("/public/**").permitAll() }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
