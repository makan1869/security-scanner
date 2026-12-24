package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UnsafeJpaSortTest {

  private val rule = UnsafeJpaSort(Config.empty)

  @Test
  fun `reports a request parameter with a strong message`() {
    val code =
        """
        @GetMapping("/users")
        fun list(@RequestParam sort: String) = repository.findAll(JpaSort.unsafe(sort))
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]").contains("request input")
  }

  @Test
  fun `reports a direction overload with a dynamic property`() {
    val code = "fun f(p: String) = JpaSort.unsafe(Sort.Direction.ASC, p)"
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).doesNotContain("request input")
  }

  @Test
  fun `reports an interpolated property`() {
    assertThat(rule.lint("fun f(p: String) = JpaSort.unsafe(\"lower(\$p)\")", compile = false))
        .hasSize(1)
  }

  @Test
  fun `ignores constant properties`() {
    val code =
        """
        fun f() = JpaSort.unsafe("LENGTH(name)")
        fun g() = JpaSort.unsafe(Sort.Direction.DESC, "LENGTH(name)", "id")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `ignores Sort by and other receivers`() {
    val code =
        """
        fun f(p: String) = Sort.by(p)
        fun g(p: String) = Other.unsafe(p)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
