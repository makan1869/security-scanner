package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HardcodedRememberMeKeyTest {

  private val rule = HardcodedRememberMeKey(Config.empty)

  @Test
  fun `reports chained key`() {
    val code =
        """
        fun f(http: HttpSecurity) { http.rememberMe().key("k") }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports lambda key`() {
    val code =
        """
        fun f(http: HttpSecurity) { http.rememberMe { it.key("k").tokenValiditySeconds(60) } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports DSL key assignment`() {
    val code =
        """
        fun f(http: HttpSecurity) { http { rememberMe { key = "k" } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports remember-me services and provider constructors`() {
    val code =
        """
        fun f() {
            TokenBasedRememberMeServices("k", uds)
            PersistentTokenBasedRememberMeServices("k", uds, repo)
            RememberMeAuthenticationProvider("k")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report externalized keys`() {
    val code =
        """
        fun f(http: HttpSecurity, props: Props) {
            http.rememberMe { it.key(props.key) }
            http { rememberMe { key = props.key } }
            TokenBasedRememberMeServices(props.key, uds)
            RememberMeAuthenticationProvider("${'$'}prefix")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report unrelated key calls`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            map.key("k")
            http.csrf { it.key("k") }
            val key = "k"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
