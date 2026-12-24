package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UserEnumerationEnabledTest {

  private val rule = UserEnumerationEnabled(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports disabled hiding of user not found`() {
    val code =
        """
        fun f(provider: DaoAuthenticationProvider) {
            provider.setHideUserNotFoundExceptions(false)
            provider.isHideUserNotFoundExceptions = false
            provider.hideUserNotFoundExceptions = false
            DaoAuthenticationProvider().apply { isHideUserNotFoundExceptions = false }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `does not report the safe setting`() {
    val code =
        """
        fun f(provider: DaoAuthenticationProvider) {
            provider.setHideUserNotFoundExceptions(true)
            provider.isHideUserNotFoundExceptions = true
            provider.setHideUserNotFoundExceptions(flag)
            provider.setOther(false)
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
