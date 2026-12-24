package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class OpenRedirectTest {

  private val rule = OpenRedirect(Config.empty)

  @Test
  fun `reports Response seeOther URI create`() {
    val code =
        """
        @GET
        fun login(@QueryParam("next") next: String): Response =
            Response.seeOther(URI.create(next)).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports URI constructor and temporaryRedirect`() {
    val code =
        """
        @GET
        fun a(@RestQuery next: String): Response {
            val r = Response.temporaryRedirect(URI(next)).build()
            return RestResponse.seeOther(URI.create(next))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports RestResponse temporaryRedirect`() {
    val code =
        """
        @GET
        fun a(@RestQuery next: String) = RestResponse.temporaryRedirect(URI.create(next))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports status location`() {
    val code =
        """
        @GET
        fun a(@RestQuery next: String) = Response.status(302).location(URI.create(next)).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Location header`() {
    val code =
        """
        @GET
        fun a(@RestQuery next: String): Response {
            Response.status(302).header("Location", next).build()
            Response.status(302).header(HttpHeaders.LOCATION, next).build()
            return Response.status(302).header("location", "http://x/" + next).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports Vertx putHeader`() {
    val code =
        """
        @GET
        fun a(@RestQuery url: String, response: HttpServerResponse) {
            response.putHeader("Location", url).setStatusCode(302).end()
            response.putHeader(HttpHeaders.LOCATION, url)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports local derived from body`() {
    val code =
        """
        @POST
        fun a(body: LoginRequest): Response {
            val target = body.next
            return Response.seeOther(URI.create(target)).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report fixed target`() {
    val code =
        """
        @GET
        fun a(@RestQuery next: String): Response = Response.seeOther(URI.create("/home")).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report fixed relative path prefix`() {
    val code =
        """
        @GET
        fun a(@RestQuery id: String): Response = Response.seeOther(URI.create("/items/${'$'}id")).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports protocol relative prefix`() {
    val code =
        """
        @GET
        fun a(@RestQuery id: String): Response = Response.seeOther(URI.create("//${'$'}id")).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report other headers`() {
    val code =
        """
        @GET
        fun a(@RestQuery v: String) = Response.ok().header("X-Name", v).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report outside request handlers`() {
    val code =
        """
        fun a(next: String) = Response.seeOther(URI.create(next)).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report redirects in GraphQL or WebSocket handlers`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Query
        class A {
            @Query
            fun go(next: String) = Response.seeOther(URI.create(next)).build()
            @OnTextMessage
            fun go2(next: String) = Response.temporaryRedirect(URI.create(next)).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
