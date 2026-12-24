package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SessionFixationProtectionDisabledTest {

  private val rule = SessionFixationProtectionDisabled(Config.empty)

  @Test
  fun `reports chained none`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.sessionManagement().sessionFixation().none()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports lambda none`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.sessionManagement { it.sessionFixation { fixation -> fixation.none() } }
            http.sessionManagement { it.sessionFixation(SessionFixationConfigurer::none) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports DSL none`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http { sessionManagement { sessionFixation { none() } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports null authenticated session strategy`() {
    val code =
        """
        val strategy = NullAuthenticatedSessionStrategy()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report other strategies or unrelated none`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.sessionManagement { it.sessionFixation { fixation -> fixation.changeSessionId() } }
            http { sessionManagement { sessionFixation { migrateSession() } } }
            val empty = items.none()
            http { sessionManagement { sessionCreationPolicy = SessionCreationPolicy.STATELESS } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
