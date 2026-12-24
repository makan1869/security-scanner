package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class QuteTemplateInjectionTest {

  private val rule = QuteTemplateInjection(Config.empty)

  private fun lint(body: String) =
      rule.lint(
          """
          class C {
              @GET
              fun run(@QueryParam("t") template: String, local: String): String {
                  $body
                  return "ok"
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports Qute fmt with a dynamic template`() {
    val findings = lint("""Qute.fmt("Hello ${'$'}local {name}").render()""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
    assertThat(lint("""Qute.fmt("Hello " + local)""")).hasSize(1)
  }

  @Test
  fun `reports engine parse with a dynamic template`() {
    assertThat(lint("""engine.parse("<p>${'$'}local</p>")""")).hasSize(1)
    assertThat(lint("""Engine.parse("<p>" + local)""")).hasSize(1)
    val code = """val t = "<p>${'$'}local</p>"; engine.parse(t)"""
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `reports templates that come from request input`() {
    assertThat(lint("""engine.parse(template).render()""")).hasSize(1)
    assertThat(lint("""Qute.fmt(template)""")).hasSize(1)
  }

  @Test
  fun `does not report constant templates`() {
    assertThat(lint("""Qute.fmt("Hello {name}").data("name", local).render()""")).isEmpty()
    assertThat(lint("""engine.parse("<p>{name}</p>")""")).isEmpty()
    assertThat(lint("""engine.parse(readTemplate())""")).isEmpty()
  }

  @Test
  fun `does not report unrelated parse and fmt calls`() {
    assertThat(lint("""LocalDate.parse(template)""")).isEmpty()
    assertThat(lint("""formatter.fmt("a ${'$'}local")""")).isEmpty()
    assertThat(lint("""parser.parse(template)""")).isEmpty()
  }
}
