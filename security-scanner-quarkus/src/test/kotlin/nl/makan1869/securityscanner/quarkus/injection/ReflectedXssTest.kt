package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ReflectedXssTest {

  private val rule = ReflectedXss(Config.empty)

  private fun lint(function: String, classAnnotation: String = "") =
      rule.lint(
          """
          @Path("/x")
          $classAnnotation
          class C {
              $function
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports html returned from an expression body`() {
    val findings =
        lint(
            """
            @GET
            @Produces(MediaType.TEXT_HTML)
            fun hello(@QueryParam("name") name: String) = "<h1>Hello ${'$'}name</h1>"
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
  }

  @Test
  fun `reports html concatenation with a text html string produces`() {
    val findings =
        lint(
            """
            @GET
            @Produces("text/html")
            fun hello(@RestQuery name: String): String {
                return "<b>" + name + "</b>"
            }
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `reports html passed to Response ok and entity`() {
    val ok =
        """
        @GET
        @Produces(MediaType.TEXT_HTML)
        fun a(@QueryParam("n") n: String): Response = Response.ok("<p>${'$'}n</p>").build()
        """
            .trimIndent()
    assertThat(lint(ok)).hasSize(1)
    val entity =
        """
        @GET
        @Produces(MediaType.TEXT_HTML)
        fun a(@QueryParam("n") n: String): Response {
            val html = "<p>${'$'}n</p>"
            return Response.status(200).entity(html).build()
        }
        """
            .trimIndent()
    assertThat(lint(entity)).hasSize(1)
  }

  @Test
  fun `uses a Produces annotation on the class`() {
    val findings =
        lint(
            """
            @GET
            fun a(@QueryParam("n") n: String) = "<p>${'$'}n</p>"
            """
                .trimIndent(),
            classAnnotation = "@Produces(MediaType.TEXT_HTML)",
        )
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `reports RawString with request input`() {
    val findings =
        lint(
            """
            @GET
            fun page(@RestQuery q: String) = Templates.page(RawString(q))
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `does not report escaped values`() {
    val escaped =
        """
        @GET
        @Produces(MediaType.TEXT_HTML)
        fun a(@QueryParam("n") n: String) = "<p>${'$'}{Encode.forHtml(n)}</p>"
        """
            .trimIndent()
    assertThat(lint(escaped)).isEmpty()
    val raw =
        """
        @GET
        fun page(@RestQuery q: String) = Templates.page(RawString(StringEscapeUtils.escapeHtml4(q)))
        """
            .trimIndent()
    assertThat(lint(raw)).isEmpty()
  }

  @Test
  fun `does not report non html or non user input`() {
    val json =
        """
        @GET
        @Produces(MediaType.APPLICATION_JSON)
        fun a(@QueryParam("n") n: String) = "<p>${'$'}n</p>"
        """
            .trimIndent()
    assertThat(lint(json)).isEmpty()
    val noInput =
        """
        @GET
        @Produces(MediaType.TEXT_HTML)
        fun a(@QueryParam("n") n: String): String {
            val local = compute()
            return "<p>${'$'}local</p>"
        }
        """
            .trimIndent()
    assertThat(lint(noInput)).isEmpty()
    val plain =
        """
        @GET
        @Produces(MediaType.TEXT_HTML)
        fun a(@QueryParam("n") n: String) = "Hello ${'$'}n"
        """
            .trimIndent()
    assertThat(lint(plain)).isEmpty()
  }

  @Test
  fun `does not report Spring style code`() {
    val spring =
        """
        @RestController
        class S {
            @GetMapping("/hello")
            fun hello(@RequestParam name: String) = "<h1>Hello ${'$'}name</h1>"
        }
        """
            .trimIndent()
    assertThat(rule.lint(spring, compile = false)).isEmpty()
  }

  @Test
  fun `does not report HTML built in GraphQL or WebSocket handlers`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Query
        class A {
            @Query
            fun hello(name: String) = "<h1>Hello ${'$'}{name}</h1>"
            @OnTextMessage
            fun hi(name: String) = "<b>${'$'}{name}</b>"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
