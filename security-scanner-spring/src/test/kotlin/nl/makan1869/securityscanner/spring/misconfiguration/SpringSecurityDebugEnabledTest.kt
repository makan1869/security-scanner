package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SpringSecurityDebugEnabledTest {

  private val rule = SpringSecurityDebugEnabled(Config.empty)

  @Test
  fun `reports debug true`() {
    val code =
        """
        @EnableWebSecurity(debug = true)
        class SecurityConfig
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report debug false or absent`() {
    val code =
        """
        @EnableWebSecurity(debug = false)
        class A
        @EnableWebSecurity
        class B
        @EnableMethodSecurity(debug = true)
        class C
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
