package nl.makan1869.securityscanner.spring.logging

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class LogInjectionTest {

  private val rule = LogInjection(Config.empty)

  private fun lint(statement: String, annotation: String = "@GetMapping(\"/search\")") =
      rule.lint(
          """
          class C {
              $annotation
              fun search(@RequestParam q: String, @PathVariable id: Long, local: String): String {
                  $statement
                  return "ok"
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports a string template with a request parameter`() {
    val findings = lint("""log.info("Search for ${'$'}q")""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A09:2025]")
  }

  @Test
  fun `reports concatenation and block templates`() {
    assertThat(lint("""log.warn("Search for " + q)""")).hasSize(1)
    assertThat(lint("""log.debug("Item ${'$'}{id}")""")).hasSize(1)
  }

  @Test
  fun `reports kotlin-logging lambdas`() {
    assertThat(lint("""logger.info { "Search for ${'$'}q" }""")).hasSize(1)
  }

  @Test
  fun `reports in other mapping annotations`() {
    assertThat(lint("""log.info("x ${'$'}q")""", "@PostMapping")).hasSize(1)
    assertThat(lint("""log.info("x ${'$'}q")""", "@RequestMapping(\"/a\")")).hasSize(1)
  }

  @Test
  fun `does not report placeholder arguments`() {
    assertThat(lint("""log.info("Search for {}", q)""")).isEmpty()
  }

  @Test
  fun `does not report sanitized values`() {
    assertThat(lint("""log.info("Search for ${'$'}{sanitize(q)}")""")).isEmpty()
    assertThat(lint("""log.info("Search for " + q.replace("\n", ""))""")).isEmpty()
    assertThat(lint("""log.info("Search for ${'$'}{URLEncoder.encode(q, "UTF-8")}")""")).isEmpty()
    assertThat(lint("""log.info("Search for ${'$'}{escapeForLog(q)}")""")).isEmpty()
  }

  @Test
  fun `does not report values that are not user input`() {
    assertThat(lint("""log.info("Search for ${'$'}local")""")).isEmpty()
    assertThat(lint("""log.info("Search started")""")).isEmpty()
  }

  @Test
  fun `does not report outside request handlers`() {
    val code =
        """
        class C {
            fun search(@RequestParam q: String) {
                log.info("Search for ${'$'}q")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report non-logger receivers`() {
    assertThat(lint("""println("Search for ${'$'}q")""")).isEmpty()
    assertThat(lint("""metrics.info("Search for ${'$'}q")""")).isEmpty()
  }

  @Test
  fun `reports interpolation in a ShellMethod`() {
    val code =
        """
        class C {
            @ShellMethod("Delete")
            fun delete(name: String) {
                log.info("deleting ${'$'}name")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports interpolation in a Command and ignores placeholders`() {
    val code =
        """
        class C {
            @Command(command = "delete")
            fun delete(@Option name: String) {
                log.info("deleting " + name)
                log.info("deleting {}", name)
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report in functions that are neither handlers nor shell commands`() {
    val code =
        """
        class C {
            fun delete(name: String) {
                log.info("deleting ${'$'}name")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports user input interpolated in a GraphQL handler`() {
    val code =
        """
        @QueryMapping
        fun book(@Argument id: String): String {
            log.info("Looking up ${'$'}{id}")
            return id
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports user input interpolated in a message handler`() {
    val code =
        """
        @MessageMapping("/chat")
        fun chat(@Payload text: String) {
            log.info("Got " + text)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report a message handler with a placeholder`() {
    val code =
        """
        @MessageMapping("/chat")
        fun chat(@Payload text: String) {
            log.info("Got {}", text)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
