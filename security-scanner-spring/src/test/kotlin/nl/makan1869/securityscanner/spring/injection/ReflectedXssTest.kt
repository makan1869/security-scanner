package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ReflectedXssTest {

  private val rule = ReflectedXss(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports template returned from rest controller`() {
    val code =
        """
        @RestController
        class C {
            @GetMapping("/hello")
            fun hello(@RequestParam name: String) = "<h1>Hello ${'$'}name</h1>"
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
  }

  @Test
  fun `reports concatenation returned in block body and ResponseBody handlers`() {
    val code =
        """
        @Controller
        class C {
            @ResponseBody
            @GetMapping("/a")
            fun a(@RequestParam q: String): String {
                return "<p>" + q + "</p>"
            }
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `reports ResponseEntity body and response writer`() {
    val code =
        """
        @RestController
        class C {
            @GetMapping("/a")
            fun a(@PathVariable id: String) = ResponseEntity.ok("<b>${'$'}id</b>")
            @GetMapping("/b")
            fun b(@RequestParam q: String, response: HttpServletResponse) {
                response.writer.write("<i>${'$'}q</i>")
            }
            @GetMapping("/c")
            fun c(@RequestParam q: String): ResponseEntity<String> {
                val html = "<i>${'$'}q</i>"
                return ResponseEntity.status(200).body(html)
            }
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `does not report escaped output`() {
    val code =
        """
        @RestController
        class C {
            @GetMapping("/a")
            fun a(@RequestParam n: String) = "<h1>${'$'}{HtmlUtils.htmlEscape(n)}</h1>"
            @GetMapping("/b")
            fun b(@RequestParam n: String) = "<h1>" + StringEscapeUtils.escapeHtml4(n) + "</h1>"
            @GetMapping("/c")
            fun c(@RequestParam n: String) = "<h1>${'$'}{Encode.forHtml(n)}</h1>"
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report plain text, non html literals or non handlers`() {
    val code =
        """
        @RestController
        class C {
            @GetMapping("/a")
            fun a(@RequestParam n: String) = "Hello ${'$'}n"
            @GetMapping("/b")
            fun b(@RequestParam n: String) = "a < b ${'$'}n"
            @GetMapping("/c")
            fun c() = "<h1>static</h1>"
            fun helper(@RequestParam n: String) = "<h1>${'$'}n</h1>"
        }
        @Controller
        class V {
            @GetMapping("/v")
            fun v(@RequestParam n: String) = "<h1>${'$'}n</h1>"
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report inside shell commands`() {
    val code =
        """
        @ShellComponent
        class C {
            @ShellMethod
            fun hello(name: String) = "<h1>Hello ${'$'}name</h1>"
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report HTML built in GraphQL or message handlers`() {
    val code =
        """
        @RestController
        class C {
            @QueryMapping
            @ResponseBody
            fun hello(@Argument name: String) = "<h1>Hello ${'$'}{name}</h1>"
            @MessageMapping("/hello")
            @ResponseBody
            fun hi(@Payload name: String) = "<b>${'$'}{name}</b>"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
