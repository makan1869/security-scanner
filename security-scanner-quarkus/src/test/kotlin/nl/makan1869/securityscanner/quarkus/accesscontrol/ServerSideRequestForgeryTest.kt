package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ServerSideRequestForgeryTest {

  private val rule = ServerSideRequestForgery(Config.empty)

  @Test
  fun `reports REST client builders with a user URL`() {
    val code =
        """
        @GET
        fun a(@QueryParam("url") url: String) =
            QuarkusRestClientBuilder.newBuilder().baseUri(URI.create(url)).build(Api::class.java)
        @GET
        fun b(@QueryParam("url") url: String) = RestClientBuilder.newBuilder().baseUrl(URL(url)).build(Api::class.java)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports Vertx absolute requests and JAX-RS client targets`() {
    val code =
        """
        @GET
        fun a(@RestQuery url: String) = webClient.getAbs(url).send()
        @POST
        fun b(@RestQuery url: String) = webClient.postAbs("${'$'}{url}/x").send()
        @GET
        fun c(@RestQuery url: String) = webClient.requestAbs(HttpMethod.GET, url).send()
        @GET
        fun d(@RestQuery url: String) = client.target(url).request().get()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports JDK, OkHttp and Apache sinks`() {
    val code =
        """
        @GET
        fun a(@QueryParam("url") url: String) = HttpRequest.newBuilder(URI.create(url)).build()
        @GET
        fun b(@QueryParam("url") url: String) = URL(url).openStream()
        @GET
        fun c(@QueryParam("url") url: String) = Request.Builder().url(url).build()
        @POST
        fun d(body: String) = HttpPost(body)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports a value derived from a GraphQL argument`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Query
        class A {
            @Query
            fun a(url: String): String {
                val target = url.trim()
                return URL(target).readText()
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report a fixed host or constants`() {
    val code =
        """
        @GET
        fun a(@QueryParam("id") id: String) = webClient.getAbs("https://api.example.com/items/" + id).send()
        @GET
        fun b() = webClient.getAbs(BASE).send()
        @GET
        fun c(@QueryParam("id") id: String) = URL("https://example.com").readText()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report code outside handlers`() {
    val code =
        """
        fun a(url: String) = webClient.getAbs(url).send()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report a value checked against an allow-list`() {
    val code =
        """
        @GET
        fun a(@QueryParam("url") url: String): Any? {
            require(url in allowedUrls)
            return webClient.getAbs(url).send()
        }
        @GET
        fun b(@QueryParam("url") url: String): Any? {
            if (URI.create(url).host != "api.example.com") return null
            return webClient.getAbs(url).send()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report look-alike calls`() {
    val code =
        """
        @GET
        fun a(@QueryParam("k") key: String) = settings.baseUri(key)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
