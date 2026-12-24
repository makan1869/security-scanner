package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PermitAllOnMutatingHandlerTest {

  private val rule = PermitAllOnMutatingHandler(Config.empty)

  @Test
  fun `reports permitAll on mutating mappings`() {
    val code =
        """
        @PreAuthorize("permitAll()")
        @PostMapping("/a")
        fun a() = 1

        @PostAuthorize("permitAll()")
        @DeleteMapping("/b")
        fun b() = 1

        @PreAuthorize("permitAll()")
        @PutMapping("/c")
        fun c() = 1

        @PreAuthorize("permitAll()")
        @PatchMapping("/d")
        fun d() = 1
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports permitAll on RequestMapping with mutating method`() {
    val code =
        """
        @PreAuthorize("permitAll()")
        @RequestMapping("/a", method = [RequestMethod.POST])
        fun a() = 1
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report GET handlers`() {
    val code =
        """
        @PreAuthorize("permitAll()")
        @GetMapping("/a")
        fun a() = 1

        @PreAuthorize("permitAll()")
        @RequestMapping("/b", method = [RequestMethod.GET])
        fun b() = 1
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report other expressions or non handlers`() {
    val code =
        """
        @PreAuthorize("hasRole('ADMIN')")
        @PostMapping("/a")
        fun a() = 1

        @PreAuthorize("permitAll()")
        fun helper() = 1
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
