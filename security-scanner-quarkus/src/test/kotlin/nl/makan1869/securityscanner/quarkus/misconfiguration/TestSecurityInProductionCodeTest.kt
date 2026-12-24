package nl.makan1869.securityscanner.quarkus.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class TestSecurityInProductionCodeTest {

  private val rule = TestSecurityInProductionCode(Config.empty)

  @Test
  fun `reports TestSecurity on class`() {
    val code =
        """
        @TestSecurity(user = "admin", roles = ["admin"])
        class AdminResource
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports TestSecurity on function`() {
    val code =
        """
        class A {
            @TestSecurity(authorizationEnabled = false)
            fun f() {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report other annotations`() {
    val code =
        """
        @RolesAllowed("admin")
        class AdminResource
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report import`() {
    val code =
        """
        import io.quarkus.test.security.TestSecurity
        class A
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
