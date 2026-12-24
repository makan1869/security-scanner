package nl.makan1869.securityscanner.core.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PermissiveCorsHeaderTest {

  private val rule = PermissiveCorsHeader(Config.empty)

  private fun lint(body: String) =
      rule.lint("fun f(request: Req, response: Res) {\n$body\n}", compile = false)

  @Test
  fun `reports wildcard and null origins`() {
    val calls =
        listOf(
            """response.setHeader("Access-Control-Allow-Origin", "*")""",
            """response.addHeader("access-control-allow-origin", "*")""",
            """response.header("Access-Control-Allow-Origin", "null")""",
            """ctx.putHeader("Access-Control-Allow-Origin", "*")""",
            """headers.putSingle("Access-Control-Allow-Origin", "*")""",
            """headers.add("Access-Control-Allow-Origin", "*")""",
            """headers.set("Access-Control-Allow-Origin", "*")""",
            """response.header(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*")""",
            """response.headers["Access-Control-Allow-Origin"] = "*"""",
        )
    calls.forEach {
      val findings = lint(it)
      assertThat(findings).describedAs(it).hasSize(1)
      assertThat(findings.single().message).startsWith("[A01:2025]")
    }
  }

  @Test
  fun `message is stronger with credentials`() {
    val code =
        """
        response.setHeader("Access-Control-Allow-Origin", "*")
        response.setHeader("Access-Control-Allow-Credentials", "true")
        """
            .trimIndent()
    assertThat(lint(code).single().message).contains("credentials")
    assertThat(lint("""response.setHeader("Access-Control-Allow-Origin", "*")""").single().message)
        .doesNotContain("credentials")
  }

  @Test
  fun `reports reflected origin`() {
    val calls =
        listOf(
            """response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"))""",
            """response.header("Access-Control-Allow-Origin", request.headers["Origin"]!!)""",
            """response.header("Access-Control-Allow-Origin", request.headers().get("Origin"))""",
            """response.headers["Access-Control-Allow-Origin"] = request.getHeader("Origin")""",
        )
    calls.forEach { assertThat(lint(it)).describedAs(it).hasSize(1) }
  }

  @Test
  fun `does not report allow listed or unrelated values`() {
    val calls =
        listOf(
            """response.setHeader("Access-Control-Allow-Origin", "https://app.example.com")""",
            """response.setHeader("Access-Control-Allow-Origin", origin)""",
            """response.setHeader("Access-Control-Allow-Origin", pick(request.getHeader("Origin")))""",
            """response.setHeader("Access-Control-Allow-Credentials", "true")""",
            """response.setHeader("Cache-Control", "*")""",
            """response.headers["X-Other"] = "*"""",
            """list.add("Access-Control-Allow-Origin")""",
        )
    calls.forEach { assertThat(lint(it)).describedAs(it).isEmpty() }
  }
}
