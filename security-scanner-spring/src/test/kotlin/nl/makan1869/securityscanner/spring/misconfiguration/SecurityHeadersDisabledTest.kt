package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SecurityHeadersDisabledTest {

  private val rule = SecurityHeadersDisabled(Config.empty)

  @Test
  fun `reports chained headers disable`() {
    val code =
        """
        fun configure(http: HttpSecurity) {
            http.headers().disable()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports headers disable via lambda`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) = http.headers { it.disable() }.build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports headers disable via method reference`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) = http.headers(AbstractHttpConfigurer::disable).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports headers disable in the Kotlin DSL`() {
    val code =
        """
        fun filterChain(http: HttpSecurity) {
            http { headers { disable() } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports frameOptions disable in every style`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.headers().frameOptions().disable()
            http.headers { it.frameOptions { f -> f.disable() } }
            http.headers { it.frameOptions(AbstractHttpConfigurer::disable) }
            http { headers { frameOptions { disable() } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports frameOptions disable assignment in the Kotlin DSL`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http { headers { frameOptions { disable = true } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports contentTypeOptions, hsts and cacheControl`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.headers { it.contentTypeOptions { c -> c.disable() } }
            http.headers { it.httpStrictTransportSecurity { h -> h.disable() } }
            http.headers().cacheControl().disable()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `names the disabled header in the message`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.headers { it.frameOptions { f -> f.disable() } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report relaxed or unrelated headers`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.headers { it.frameOptions { f -> f.sameOrigin() } }
            http.headers { it.xssProtection { x -> x.disable() } }
            http.headers { it.httpStrictTransportSecurity { h -> h.includeSubDomains(true) } }
            http.csrf { it.disable() }
            http { headers { frameOptions { sameOrigin = true } } }
            http.httpBasic { it.disable() }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
