package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakSecurityHeaderValueTest {

  private val rule = WeakSecurityHeaderValue(Config.empty)

  @Test
  fun `reports weak script sources`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.contentSecurityPolicy("script-src 'self' 'unsafe-inline'") }
            http.headers { it.contentSecurityPolicy { c -> c.policyDirectives("script-src *") } }
            http.headers { it.contentSecurityPolicy("default-src 'self' data:") }
            http.headers { it.contentSecurityPolicy("script-src 'unsafe-eval'") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports object-src wildcard and the header writer`() {
    val code =
        """
        fun f() {
            ContentSecurityPolicyHeaderWriter("script-src 'self'; object-src *")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports the policy assigned in the Kotlin DSL`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http { headers { contentSecurityPolicy { policyDirectives = "script-src http:" } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report strict policies`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.contentSecurityPolicy("script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'") }
            http.headers { it.contentSecurityPolicy("default-src 'self'") }
            http.headers { it.contentSecurityPolicy("script-src 'nonce-abc' 'unsafe-inline'") }
            http.headers { it.contentSecurityPolicy("default-src 'self' 'unsafe-inline'; script-src 'self'") }
            http.headers { it.contentSecurityPolicy(policy) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports a short HSTS max age`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.httpStrictTransportSecurity { h -> h.maxAgeInSeconds(3600) } }
            http { headers { httpStrictTransportSecurity { maxAgeInSeconds = 100 } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report a long or dynamic HSTS max age`() {
    val code =
        """
        fun f(http: HttpSecurity, ttl: Long) {
            http.headers { it.httpStrictTransportSecurity { h -> h.maxAgeInSeconds(31536000) } }
            http.headers { it.httpStrictTransportSecurity { h -> h.maxAgeInSeconds(ttl) } }
            http.headers { it.httpStrictTransportSecurity { h -> h.maxAgeInSeconds(63_072_000L) } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports includeSubDomains false for HSTS only`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.httpStrictTransportSecurity { h -> h.includeSubDomains(false) } }
            http { headers { httpStrictTransportSecurity { includeSubDomains = false } } }
            dns.includeSubDomains(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports unsafe-url referrer policy`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.referrerPolicy(ReferrerPolicy.UNSAFE_URL) }
            ReferrerPolicyHeaderWriter(ReferrerPolicyHeaderWriter.ReferrerPolicy.UNSAFE_URL)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report safe referrer policies`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.referrerPolicy(ReferrerPolicy.NO_REFERRER) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports frame options allow from`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.frameOptions { f -> f.allowFrom("https://a.example.com") } }
            XFrameOptionsHeaderWriter(XFrameOptionsMode.ALLOW_FROM)
            other.allowFrom("x")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report same origin frame options`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.headers { it.frameOptions { f -> f.sameOrigin() } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
