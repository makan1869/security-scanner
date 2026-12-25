package nl.makan1869.securityscanner.quarkus.logging

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class LogInjectionTest {

  private val rule = LogInjection(Config.empty)

  private fun lint(statement: String, annotation: String = "@GET") =
      rule.lint(
          """
          class C {
              $annotation
              fun search(@RestQuery q: String, @PathParam("id") id: Long): String {
                val local = compute()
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
    val findings = lint("""Log.info("Search for ${'$'}q")""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A09:2025]")
  }

  @Test
  fun `reports JBoss logging variants and concatenation`() {
    assertThat(lint("""log.infof("Search for " + q)""")).hasSize(1)
    assertThat(lint("""log.warnv("Item ${'$'}{id}")""")).hasSize(1)
    assertThat(lint("""log.debug("Search for ${'$'}q")""")).hasSize(1)
    assertThat(lint("""log.errorf(e, "Search for ${'$'}q")""")).hasSize(1)
    assertThat(lint("""logger.info { "Search for ${'$'}q" }""")).hasSize(1)
  }

  @Test
  fun `reports in Reactive Routes handlers`() {
    assertThat(lint("""Log.info("Search for ${'$'}q")""", annotation = "@Route(path = \"/s\")"))
        .hasSize(1)
  }

  @Test
  fun `does not report placeholder arguments`() {
    assertThat(lint("""log.infof("Search for %s", q)""")).isEmpty()
    assertThat(lint("""Log.infov("Search for {0}", q)""")).isEmpty()
    assertThat(lint("""log.infof("id %d and %s", id, q)""")).isEmpty()
    assertThat(lint("""log.errorf(e, "Search for %s", q)""")).isEmpty()
  }

  @Test
  fun `does not report sanitized values`() {
    assertThat(lint("""Log.info("Search for ${'$'}{sanitize(q)}")""")).isEmpty()
    assertThat(lint("""log.info("Search for " + q.replace("\n", ""))""")).isEmpty()
  }

  @Test
  fun `does not report non user input or other handlers`() {
    assertThat(lint("""log.info("Search for ${'$'}local")""")).isEmpty()
    assertThat(lint("""log.info("Search")""")).isEmpty()
    assertThat(lint("""log.info("Search for ${'$'}q")""", annotation = "")).isEmpty()
    assertThat(lint("""other.infof("Search for ${'$'}q")""")).isEmpty()
  }

  @Test
  fun `does not report Spring style code`() {
    val code =
        """
        class C {
            @GetMapping("/s")
            fun search(@RequestParam q: String): String {
                log.info("Search for ${'$'}q")
                return "ok"
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports user input interpolated in GraphQL and WebSocket handlers`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Mutation
        class A {
            @Mutation
            fun save(name: String): String {
                log.info("Saving ${'$'}{name}")
                return name
            }
            @OnTextMessage
            fun message(connection: WebSocketConnection, text: String) {
                log.info("Got " + text)
            }
            @OnMessage
            fun legacy(session: Session, text: String) {
                log.info("Got ${'$'}{text}")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report the connection parameter of a WebSocket handler`() {
    val code =
        """
        class A {
            @OnTextMessage
            fun message(connection: WebSocketConnection, text: String) {
                log.info("Connection ${'$'}{connection}")
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
