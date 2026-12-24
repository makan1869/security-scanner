package nl.makan1869.securityscanner.core.logging

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SensitiveDataLoggedTest {

  private val rule = SensitiveDataLogged(Config.empty)

  private fun lint(statement: String) =
      rule.lint(
          """
          fun f(user: User, password: String, token: String, request: HttpServletRequest) {
              $statement
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports an interpolated password`() {
    val findings = lint("""log.info("Login of ${'$'}{user.name} with password ${'$'}password")""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A09:2025]")
  }

  @Test
  fun `reports a property access to a sensitive field`() {
    assertThat(lint("""logger.warn("user ${'$'}{user.password}")""")).hasSize(1)
  }

  @Test
  fun `reports concatenation of a token`() {
    assertThat(lint("""log.debug("token=" + token)""")).hasSize(1)
  }

  @Test
  fun `reports a sensitive placeholder argument`() {
    assertThat(lint("""log.info("token {}", token)""")).hasSize(1)
  }

  @Test
  fun `reports kotlin-logging lambdas`() {
    assertThat(lint("""logger.info { "token=${'$'}token" }""")).hasSize(1)
  }

  @Test
  fun `reports slf4j fluent calls`() {
    val findings =
        lint("""log.atInfo().addArgument(token).log("x")""") +
            lint("""log.atInfo().log("secret {}", user.secret)""")
    assertThat(findings).hasSize(2)
  }

  @Test
  fun `reports logging all header names or the authorization header`() {
    assertThat(lint("""log.info("headers {}", request.headerNames)""")).hasSize(1)
    assertThat(lint("""log.info("auth {}", request.getHeader("Authorization"))""")).hasSize(1)
    assertThat(lint("""log.info("auth {}", request.getHeader(HttpHeaders.AUTHORIZATION))"""))
        .hasSize(1)
  }

  @Test
  fun `reports getter calls of sensitive values`() {
    assertThat(lint("""log.info("x " + user.getToken())""")).hasSize(1)
  }

  @Test
  fun `does not report words in string literals`() {
    assertThat(lint("""log.info("password reset requested for ${'$'}{user.name}")""")).isEmpty()
    assertThat(lint("""log.info("Invalid token received")""")).isEmpty()
  }

  @Test
  fun `does not report metadata, masked values or null checks`() {
    assertThat(lint("""log.debug("len {}", token.length)""")).isEmpty()
    assertThat(lint("""log.debug("x " + mask(token))""")).isEmpty()
    assertThat(lint("""log.debug("x " + maskedToken)""")).isEmpty()
    assertThat(lint("""log.debug("has " + (token != null))""")).isEmpty()
    assertThat(lint("""log.debug("x " + passwordEncoder.encode(user.name))""")).isEmpty()
    assertThat(lint("""log.info("x " + request.getHeader("User-Agent"))""")).isEmpty()
  }

  @Test
  fun `does not report receivers that are not loggers`() {
    assertThat(lint("""audit.info("token " + token)""")).isEmpty()
    assertThat(lint("""println("token " + token)""")).isEmpty()
    assertThat(lint("""check(token.isNotEmpty())""")).isEmpty()
  }

  @Test
  fun `honours custom sensitive names`() {
    val custom = SensitiveDataLogged(TestConfig("sensitiveNames" to "(?i).*pin.*"))
    val code = """fun f(pin: String, token: String) { log.info("x " + pin + token) }"""
    assertThat(custom.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports whole request data`() {
    val statements =
        listOf(
            """log.info("p {}", request.parameterMap)""",
            """log.info("p {}", request.getParameterMap())""",
            """log.info("body {}", request.reader.readText())""",
            """log.info("in {}", request.inputStream)""",
            """log.info("req {}", request)""",
            """log.info("req ${'$'}request")""",
            """log.info("req " + request)""",
            """logger.info { "params ${'$'}{request.parameterMap}" }""",
            """log.info("h {}", headers)""",
            """log.info("h {}", servletRequest.getInputStream())""",
        )
    statements.forEach { statement ->
      val code =
          """
          fun f(request: HttpServletRequest, headers: HttpHeaders, servletRequest: ServletRequest) {
              $statement
          }
          """
              .trimIndent()
      assertThat(rule.lint(code, compile = false)).describedAs(statement).hasSize(1)
    }
  }

  @Test
  fun `does not report harmless request data or undeclared receivers`() {
    val statements =
        listOf(
            """log.info("ua {}", request.getHeader("User-Agent"))""",
            """log.info("uri {}", request.requestURI)""",
            """log.info("m {}", request.method)""",
            """log.info("m {}", describe(request))""",
            """log.info("p {}", other.parameterMap)""",
            """log.info("p {}", map)""",
        )
    statements.forEach { statement ->
      val code =
          """
          fun f(request: HttpServletRequest, other: Foo, map: Map<String, String>) {
              $statement
          }
          """
              .trimIndent()
      assertThat(rule.lint(code, compile = false)).describedAs(statement).isEmpty()
    }
  }
}
