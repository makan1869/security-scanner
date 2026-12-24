package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class CsrfProtectionDisabledTest {

  private val rule = CsrfProtectionDisabled(Config.empty)

  @Test
  fun `reports csrf disable in the legacy chained style`() {
    val code =
        """
        fun configure(http: HttpSecurity) {
            http.csrf().disable()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports csrf disable via lambda`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) = http.csrf { it.disable() }.build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports csrf disable via method reference`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) = http.csrf(AbstractHttpConfigurer::disable).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports csrf disable in the Kotlin DSL`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) {
            http {
                csrf { disable() }
            }
        }
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A01:2025]")
  }

  @Test
  fun `does not report other disabled configurers`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) {
            http.httpBasic { it.disable() }
            http { formLogin { disable() } }
            http.csrf { it.ignoringRequestMatchers("/webhook") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports catch-all ignoring patterns`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.csrf { it.ignoringRequestMatchers("/**") }
            http.csrf { it.ignoringRequestMatchers("/*") }
            http.csrf().ignoringAntMatchers("/**")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports catch-all ignoring matcher objects`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.csrf { it.ignoringRequestMatchers(AntPathRequestMatcher("/**")) }
            http.csrf { it.ignoringRequestMatchers(AnyRequestMatcher.INSTANCE) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports catch-all ignoring in the Kotlin DSL`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http { csrf { ignoringRequestMatchers("/**") } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report specific ignored paths`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.csrf { it.ignoringRequestMatchers("/webhooks/**", "/api/*/hook") }
            http.csrf { it.ignoringRequestMatchers(AntPathRequestMatcher("/webhooks/**")) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
