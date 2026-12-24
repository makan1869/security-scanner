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
}
