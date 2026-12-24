package nl.makan1869.securityscanner.spring.exceptions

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
    val findings = lint("AuthenticationException", "")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A10:2025]")
  }

  @Test
  fun `reports a catch block that only logs`() {
    assertThat(lint("AuthenticationException", "log.warn(\"auth failed\", e)")).hasSize(1)
    assertThat(lint("AccessDeniedException", "e.printStackTrace()")).hasSize(1)
    assertThat(lint("BadCredentialsException", "logger.info { \"bad\" }")).hasSize(1)
  }

  @Test
  fun `reports returning true`() {
    assertThat(
            lint(
                "InvalidBearerTokenException",
                listOf("log.warn(1)", "return true").joinToString("\n"),
            ),
        )
        .hasSize(1)
  }

  @Test
  fun `reports continuing the servlet or reactive filter chain`() {
    assertThat(lint("AuthenticationException", "chain.doFilter(request, response)")).hasSize(1)
    assertThat(lint("AccessDeniedException", "filterChain.doFilter(request, response)")).hasSize(1)
    assertThat(lint("BadCredentialsException", "chain.filter(exchange)")).hasSize(1)
  }

  @Test
  fun `reports fully qualified exception types`() {
    assertThat(
            lint("org.springframework.security.core.AuthenticationException", ""),
        )
        .hasSize(1)
  }

  @Test
  fun `does not report rethrowing or throwing`() {
    assertThat(lint("AuthenticationException", "throw e")).isEmpty()
    assertThat(lint("AuthenticationException", "throw BadCredentialsException(\"x\", e)")).isEmpty()
  }

  @Test
  fun `does not report denials`() {
    assertThat(lint("AuthenticationException", "return false")).isEmpty()
    assertThat(lint("AuthenticationException", "return")).isEmpty()
    assertThat(lint("AuthenticationException", "response.status = 401")).isEmpty()
    assertThat(lint("AuthenticationException", "response.sendError(401)")).isEmpty()
  }

  @Test
  fun `does not report Spring fail closed calls`() {
    assertThat(
            lint(
                "AuthenticationException",
                "entryPoint.commence(request, response, e)\nchain.doFilter(request, response)",
            ),
        )
        .isEmpty()
    assertThat(
            lint(
                "AuthenticationException",
                "SecurityContextHolder.clearContext()\nchain.doFilter(request, response)",
            ),
        )
        .isEmpty()
  }

  @Test
  fun `does not report JDK and third party exceptions that the core rule covers`() {
    assertThat(lint("SecurityException", "")).isEmpty()
    assertThat(lint("JwtException", "chain.doFilter(request, response)")).isEmpty()
    assertThat(lint("SSLException", "return true")).isEmpty()
  }

  @Test
  fun `does not report other exception types or other work`() {
    assertThat(lint("IOException", "")).isEmpty()
    assertThat(lint("Exception", "chain.doFilter(request, response)")).isEmpty()
    assertThat(lint("AuthenticationException", "failures.increment()")).isEmpty()
  }

  @Test
  fun `honours a custom list of exception types`() {
    val custom = FailOpenSecurityCheck(TestConfig("exceptionTypes" to listOf("MyAuthException")))
    val code = "fun f() { try { a() } catch (e: MyAuthException) { } }"
    assertThat(custom.lint(code, compile = false)).hasSize(1)
    val code2 = "fun f() { try { a() } catch (e: AuthenticationException) { } }"
    assertThat(custom.lint(code2, compile = false)).isEmpty()
  }
}
