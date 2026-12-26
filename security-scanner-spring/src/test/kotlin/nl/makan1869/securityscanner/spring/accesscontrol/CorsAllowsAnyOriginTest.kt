package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class CorsAllowsAnyOriginTest {

  private val rule = CorsAllowsAnyOrigin(Config.empty)

  @Test
  fun `reports bare CrossOrigin annotation`() {
    val code =
        """
        @CrossOrigin
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports CrossOrigin with wildcard origins`() {
    val code =
        """
        @CrossOrigin(origins = ["*"])
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports CrossOrigin with positional wildcard`() {
    val code =
        """
        @CrossOrigin("*")
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports CrossOrigin with wildcard origin patterns`() {
    val code =
        """
        @CrossOrigin(originPatterns = ["*"])
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports allowedOrigins wildcard`() {
    val code =
        """
        fun f(registry: CorsRegistry) { registry.addMapping("/**").allowedOrigins("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports allowedOriginPatterns wildcard`() {
    val code =
        """
        fun f(registry: CorsRegistry) { registry.addMapping("/**").allowedOriginPatterns("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports CorsConfiguration add methods`() {
    val code =
        """
        fun f(c: CorsConfiguration) {
            c.addAllowedOrigin("*")
            c.addAllowedOriginPattern("*")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports property assignment`() {
    val code =
        """
        fun f(c: CorsConfiguration) {
            c.allowedOrigins = listOf("*")
            c.allowedOriginPatterns = arrayListOf("*")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports property assignment in apply`() {
    val code =
        """
        val c = CorsConfiguration().apply { allowedOrigins = listOf("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports applyPermitDefaultValues`() {
    val code =
        """
        val c = CorsConfiguration().applyPermitDefaultValues()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports wildcard in lambda style cors`() {
    val code =
        """
        fun f(http: HttpSecurity) = http.cors { it.configurationSource { c -> CorsConfiguration().also { it.addAllowedOrigin("*") } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report explicit origins`() {
    val code =
        """
        @CrossOrigin(origins = ["https://app.example.com"])
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report explicit origins in registry`() {
    val code =
        """
        fun f(registry: CorsRegistry) { registry.addMapping("/**").allowedOrigins("https://a.example.com") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report wildcard methods or headers`() {
    val code =
        """
        fun f(registry: CorsRegistry) { registry.addMapping("/**").allowedOrigins("https://a.example.com").allowedMethods("*").allowedHeaders("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report property assignment with explicit origins`() {
    val code =
        """
        fun f(c: CorsConfiguration) { c.allowedOrigins = listOf("https://a.example.com") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports reflected origin header`() {
    val code =
        """
        fun f(c: CorsConfiguration, request: HttpServletRequest) {
            c.addAllowedOrigin(request.getHeader("Origin"))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports reflected origin through a local value`() {
    val code =
        """
        fun f(c: CorsConfiguration, request: HttpServletRequest) {
            val origin = request.getHeader("Origin")
            c.allowedOrigins = listOf(origin)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports origin read from headers index and property`() {
    val code =
        """
        fun f(c: CorsConfiguration, headers: HttpHeaders, exchange: ServerWebExchange) {
            c.addAllowedOriginPattern(headers["Origin"]!!)
            c.setAllowedOrigins(listOf(exchange.request.headers.origin))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report an origin validated before use`() {
    val code =
        """
        fun f(c: CorsConfiguration, request: HttpServletRequest) {
            val origin = request.getHeader("Origin")
            if (origin in allowed) c.addAllowedOrigin(origin)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports the null origin`() {
    val code =
        """
        fun f(c: CorsConfiguration) { c.addAllowedOrigin("null") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports plain http origins`() {
    val code =
        """
        fun f(r: CorsRegistry) { r.addMapping("/a").allowedOrigins("http://app.example.com") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports plain http origin in CrossOrigin`() {
    val code =
        """
        @CrossOrigin(origins = ["http://app.example.com"])
        @GetMapping("/a")
        fun a() = "a"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report https or local http origins`() {
    val code =
        """
        fun f(r: CorsRegistry) {
            r.addMapping("/a").allowedOrigins("https://app.example.com")
            r.addMapping("/b").allowedOrigins("http://localhost:3000", "http://127.0.0.1:8080")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports websocket handler wildcard`() {
    val code =
        """
        fun f(registry: WebSocketHandlerRegistry) { registry.addHandler(handler, "/ws").setAllowedOrigins("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports stomp endpoint wildcard patterns`() {
    val code =
        """
        fun f(registry: StompEndpointRegistry) { registry.addEndpoint("/stomp").setAllowedOriginPatterns("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report websocket default or explicit origin`() {
    val code =
        """
        fun f(registry: StompEndpointRegistry) {
            registry.addEndpoint("/stomp")
            registry.addEndpoint("/s2").setAllowedOrigins("https://app.example.com")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report applyPermitDefaultValues when the chain sets the origins`() {
    val code =
        """
        val a = CorsConfiguration().applyPermitDefaultValues().apply { allowedOrigins = properties.allowedOrigins }
        val b = CorsConfiguration().applyPermitDefaultValues().also { it.setAllowedOrigins(trusted) }
        val c = CorsConfiguration().apply { allowedOrigins = trusted }.applyPermitDefaultValues()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports applyPermitDefaultValues when the chain keeps the wildcard`() {
    val code =
        """
        val a = CorsConfiguration().applyPermitDefaultValues().apply { addAllowedOrigin("https://a.example.com") }
        val b = CorsConfiguration().applyPermitDefaultValues().apply { allowedOriginPatterns = listOf("https://*.example.com") }
        val c = CorsConfiguration().applyPermitDefaultValues().apply { allowedOrigins = listOf("*") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report applyPermitDefaultValues in a block that sets the origins`() {
    val code =
        """
        val a = CorsConfiguration().apply { applyPermitDefaultValues(); allowedOrigins = trusted }
        val b = CorsConfiguration().apply { allowedOriginPatterns = patterns }.applyPermitDefaultValues()
        val c = with(config) { allowedOriginPatterns = patterns; applyPermitDefaultValues() }
        val d = CorsConfiguration().applyPermitDefaultValues().also { cors -> cors.allowedOrigins = trusted }
        val e = CorsConfiguration().run { applyPermitDefaultValues(); this.setAllowedOrigins(trusted); this }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports applyPermitDefaultValues when the origins are set on another object or too late`() {
    val code =
        """
        val a = CorsConfiguration().applyPermitDefaultValues().also { otherConfig.allowedOrigins = trusted }
        val b = CorsConfiguration().applyPermitDefaultValues().also { audit.setAllowedOrigins(trusted) }
        val c = CorsConfiguration().apply { applyPermitDefaultValues(); allowedOriginPatterns = patterns }
        val d = CorsConfiguration().apply { applyPermitDefaultValues(); addAllowedOrigin("https://a.example.com") }
        val e = CorsConfiguration().also { it.applyPermitDefaultValues() }.apply { other.allowedOrigins = trusted }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(5)
  }
}
