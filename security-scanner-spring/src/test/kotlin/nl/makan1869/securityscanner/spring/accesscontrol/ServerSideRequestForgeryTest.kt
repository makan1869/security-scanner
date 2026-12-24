package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ServerSideRequestForgeryTest {

  private val rule = ServerSideRequestForgery(Config.empty)

  @Test
  fun `reports RestTemplate calls with a user URL`() {
    val code =
        """
        @GetMapping("/fetch")
        fun fetch(@RequestParam url: String) = restTemplate.getForObject(url, String::class.java)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports RestTemplate call through a local value and a template`() {
    val code =
        """
        @GetMapping("/fetch")
        fun fetch(@RequestParam host: String): String? {
            val target = "https://${'$'}{host}/data"
            return restTemplate.getForEntity(target, String::class.java).body
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports RestTemplate declared with another name`() {
    val code =
        """
        class C {
            private val client: RestTemplate = RestTemplate()
            @GetMapping("/fetch")
            fun fetch(@RequestParam url: String) = client.exchange(URI.create(url), HttpMethod.GET, null, String::class.java)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports WebClient and RestClient uri and baseUrl`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam url: String) = webClient.get().uri(url).retrieve()
        @GetMapping("/b")
        fun b(@RequestParam url: String) = RestClient.create(url)
        @GetMapping("/c")
        fun c(@RequestParam url: String) = WebClient.builder().baseUrl(url).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports JDK HttpRequest and URL sinks`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam url: String) = HttpRequest.newBuilder(URI.create(url)).build()
        @GetMapping("/b")
        fun b(@RequestParam url: String) = HttpRequest.newBuilder().uri(URI(url)).build()
        @GetMapping("/c")
        fun c(@RequestParam url: String) = URL(url).openConnection()
        @GetMapping("/d")
        fun d(@RequestParam url: String) = URL(url).readText()
        @GetMapping("/e")
        fun e(@RequestParam url: String) = URI.create(url).toURL().openStream()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(5)
  }

  @Test
  fun `reports OkHttp and Apache sinks`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam url: String) = Request.Builder().url(url).build()
        @GetMapping("/b")
        fun b(@RequestParam url: String) = HttpGet(url)
        @PostMapping("/c")
        fun c(@RequestBody url: String) = HttpPost(url)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports a GraphQL argument and a message payload`() {
    val code =
        """
        @QueryMapping
        fun a(@Argument url: String) = restTemplate.getForObject(url, String::class.java)
        @MessageMapping("/b")
        fun b(@Payload url: String) = restTemplate.getForObject(url, String::class.java)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report user input in URI template variables`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@PathVariable id: String) =
            restTemplate.getForObject("https://api.example.com/items/{id}", String::class.java, id)
        @GetMapping("/b")
        fun b(@PathVariable id: String) = webClient.get().uri("/items/{id}", id).retrieve()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report a fixed host or a fixed builder base`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@PathVariable id: String) = restTemplate.getForObject("https://api.example.com/items/" + id, String::class.java)
        @GetMapping("/b")
        fun b(@RequestParam q: String): String? {
            val uri = UriComponentsBuilder.fromHttpUrl(BASE_URL).path("/search").queryParam("q", q).toUriString()
            return restTemplate.getForObject(uri, String::class.java)
        }
        @GetMapping("/c")
        fun c(@RequestParam q: String) = webClient.get().uri("/search?q=${'$'}{q}").retrieve()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports a URI builder that starts from user input`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam base: String) =
            restTemplate.getForObject(UriComponentsBuilder.fromHttpUrl(base).path("/x").toUriString(), String::class.java)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report constants or values that are not user input`() {
    val code =
        """
        @GetMapping("/a")
        fun a() = restTemplate.getForObject(URL, String::class.java)
        fun b(url: String) = restTemplate.getForObject(url, String::class.java)
        @GetMapping("/c")
        fun c(@RequestParam id: String) = URL("https://example.com").readText()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report a value checked against an allow-list`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam url: String): String? {
            require(url in allowedUrls)
            return restTemplate.getForObject(url, String::class.java)
        }
        @GetMapping("/b")
        fun b(@RequestParam url: String): String? {
            if (!allowed.contains(url)) return null
            return restTemplate.getForObject(url, String::class.java)
        }
        @GetMapping("/c")
        fun c(@RequestParam url: String): String? {
            val uri = URI.create(url)
            if (uri.host != "api.example.com") return null
            return restTemplate.getForObject(uri, String::class.java)
        }
        @GetMapping("/d")
        fun d(@RequestParam url: String): String? {
            if (!url.startsWith("https://api.example.com/")) return null
            return restTemplate.getForObject(url, String::class.java)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report look-alike calls`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam key: String) = cache.getForObject(key)
        @GetMapping("/b")
        fun b(@RequestParam key: String) = map.put(key, 1)
        @GetMapping("/c")
        fun c(@RequestParam key: String) = repository.delete(key)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
