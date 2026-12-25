package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class RegexInjectionTest {

  private val rule = RegexInjection(Config.empty)

  @Test
  fun `reports Regex, toRegex and Pattern compile with user input`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam q: String) = Regex(q).containsMatchIn("x")
        @GetMapping("/b")
        fun b(@RequestParam q: String) = q.toRegex()
        @GetMapping("/c")
        fun c(@RequestParam q: String) = Pattern.compile(q)
        @GetMapping("/d")
        fun d(@RequestParam q: String) = Pattern.matches(q, "x")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports a pattern built by concatenation or through a local value`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam q: String) = Regex("^" + q + ".*")
        @GetMapping("/b")
        fun b(@RequestParam q: String): Boolean {
            val pattern = "(${'$'}{q})+"
            return "x".matches(pattern)
        }
        @GetMapping("/c")
        fun c(@RequestParam q: String, text: String) = text.replace(Regex(q), "")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports GraphQL and message handlers`() {
    val code =
        """
        @QueryMapping
        fun a(@Argument q: String) = Regex(q)
        @MessageMapping("/b")
        fun b(@Payload q: String) = q.toRegex()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report escaped or literal patterns`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam q: String) = Regex(Regex.escape(q))
        @GetMapping("/b")
        fun b(@RequestParam q: String) = Pattern.compile(Pattern.quote(q))
        @GetMapping("/c")
        fun c(@RequestParam q: String) = Regex(q, RegexOption.LITERAL)
        @GetMapping("/d")
        fun d(@RequestParam q: String) = Pattern.compile(q, Pattern.LITERAL)
        @GetMapping("/e")
        fun e(@RequestParam q: String): Regex {
            val safe = Regex.escape(q)
            return Regex("^" + safe)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report user input as the subject of a match`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam q: String) = EMAIL.matches(q)
        @GetMapping("/b")
        fun b(@RequestParam q: String) = Regex("[a-z]+").containsMatchIn(q)
        @GetMapping("/c")
        fun c(@RequestParam q: String) = Pattern.compile("a+").matcher(q).matches()
        @GetMapping("/d")
        fun d(@RequestParam q: String): Boolean {
            val regex = Regex("[a-z]+")
            return regex.matches(q)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report code outside handlers or constant patterns`() {
    val code =
        """
        fun a(q: String) = Regex(q)
        @GetMapping("/b")
        fun b() = Regex("[a-z]+")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
