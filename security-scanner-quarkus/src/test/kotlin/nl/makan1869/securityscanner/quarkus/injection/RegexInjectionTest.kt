package nl.makan1869.securityscanner.quarkus.injection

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
        @GET
        fun a(@QueryParam("q") q: String) = Regex(q).containsMatchIn("x")
        @GET
        fun b(@RestQuery q: String) = q.toRegex()
        @POST
        fun c(body: String) = Pattern.compile(body)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports GraphQL and WebSocket handlers`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Query
        class A {
            @Query
            fun a(q: String) = Regex(q)
            @OnTextMessage
            fun b(q: String) = q.toRegex()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report escaped or literal patterns`() {
    val code =
        """
        @GET
        fun a(@QueryParam("q") q: String) = Regex(Regex.escape(q))
        @GET
        fun b(@QueryParam("q") q: String) = Pattern.compile(Pattern.quote(q))
        @GET
        fun c(@QueryParam("q") q: String) = Regex(q, RegexOption.LITERAL)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report user input as the subject of a match`() {
    val code =
        """
        @GET
        fun a(@QueryParam("q") q: String) = EMAIL.matches(q)
        @GET
        fun b(@QueryParam("q") q: String) = Regex("[a-z]+").containsMatchIn(q)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report code outside handlers`() {
    val code =
        """
        fun a(q: String) = Regex(q)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
