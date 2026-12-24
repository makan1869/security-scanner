package nl.makan1869.securityscanner.core.exceptions

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class FailOpenSecurityCheckTest {

  private val rule = FailOpenSecurityCheck(Config.empty)

  private fun lint(type: String, body: String) =
      rule.lint(
          """
          fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain): Boolean {
              try {
                  authenticate(request)
              } catch (e: $type) {
                  $body
              }
              chain.doFilter(request, response)
              return false
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports an empty catch block`() {
    val findings = lint("JwtException", "")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A10:2025]")
  }

  @Test
  fun `reports a catch block that only logs`() {
    assertThat(lint("SecurityException", "log.warn(\"auth failed\", e)")).hasSize(1)
    assertThat(lint("CertificateException", "e.printStackTrace()")).hasSize(1)
    assertThat(lint("JOSEException", "logger.info { \"bad\" }")).hasSize(1)
  }

  @Test
  fun `reports returning true`() {
    assertThat(lint("SignatureException", listOf("log.warn(1)", "return true").joinToString("\n")))
        .hasSize(1)
  }

  @Test
  fun `reports continuing the filter chain`() {
    assertThat(lint("JWTVerificationException", "chain.doFilter(request, response)")).hasSize(1)
    assertThat(lint("ExpiredJwtException", "filterChain.doFilter(request, response)")).hasSize(1)
  }

  @Test
  fun `does not report Spring Security exceptions or reactive chains`() {
    assertThat(lint("AuthenticationException", "")).isEmpty()
    assertThat(lint("AccessDeniedException", "chain.doFilter(request, response)")).isEmpty()
    assertThat(lint("BadCredentialsException", "log.warn(\"x\")")).isEmpty()
    assertThat(lint("InvalidBearerTokenException", "return true")).isEmpty()
    assertThat(lint("SSLException", "chain.filter(exchange)")).isEmpty()
  }

  @Test
  fun `reports fully qualified exception types`() {
    assertThat(lint("java.security.GeneralSecurityException", "")).hasSize(1)
  }

  @Test
  fun `does not report rethrowing or throwing`() {
    assertThat(lint("JwtException", "throw e")).isEmpty()
    assertThat(lint("JwtException", "throw IllegalStateException(\"x\", e)")).isEmpty()
  }

  @Test
  fun `does not report denials`() {
    assertThat(lint("JwtException", "return false")).isEmpty()
    assertThat(lint("JwtException", "return null")).isEmpty()
    assertThat(lint("JwtException", "return")).isEmpty()
    assertThat(lint("JwtException", "response.status = 401")).isEmpty()
    assertThat(lint("JwtException", "response.sendError(401)")).isEmpty()
  }

  @Test
  fun `does not report other exception types`() {
    assertThat(lint("IOException", "")).isEmpty()
    assertThat(lint("Exception", "chain.doFilter(request, response)")).isEmpty()
  }

  @Test
  fun `does not report other work in the catch block`() {
    assertThat(lint("JwtException", "failures.increment()")).isEmpty()
  }

  @Test
  fun `honours a custom list of exception types`() {
    val custom = FailOpenSecurityCheck(TestConfig("exceptionTypes" to listOf("MyAuthException")))
    val code = "fun f() { try { a() } catch (e: MyAuthException) { } }"
    assertThat(custom.lint(code, compile = false)).hasSize(1)
    val code2 = "fun f() { try { a() } catch (e: JwtException) { } }"
    assertThat(custom.lint(code2, compile = false)).isEmpty()
  }
}
