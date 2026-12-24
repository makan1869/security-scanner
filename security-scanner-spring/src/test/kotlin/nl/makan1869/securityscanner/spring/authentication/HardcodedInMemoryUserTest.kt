package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HardcodedInMemoryUserTest {

  private val rule = HardcodedInMemoryUser(Config.empty)

  @Test
  fun `reports User builders with a literal password`() {
    val code =
        """
        fun f() {
            User.withUsername("a").password("{noop}x").roles("USER").build()
            User.builder().username("a").password("x").build()
            User.withDefaultPasswordEncoder().username("a").password("x").build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports an encoded literal password`() {
    val code =
        """
        fun f(encoder: PasswordEncoder) = User.withUsername("a").password(encoder.encode("x")).build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports inMemoryAuthentication users`() {
    val code =
        """
        fun f(auth: AuthenticationManagerBuilder) {
            auth.inMemoryAuthentication().withUser("admin").password("x").roles("ADMIN")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports the User constructor when it is the Spring User`() {
    val code =
        """
        import org.springframework.security.core.userdetails.User

        fun f() = InMemoryUserDetailsManager(User("a", "secret", listOf()))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports a User constructor inside an in-memory store`() {
    val code =
        """
        fun f() = MapReactiveUserDetailsService(User("a", "secret", authorities))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report externalized passwords`() {
    val code =
        """
        fun f(props: Props, encoder: PasswordEncoder) {
            User.withUsername("a").password(props.password).build()
            User.withUsername("a").password(encoder.encode(props.password)).build()
            User.withUsername("a").password("${'$'}props").build()
            InMemoryUserDetailsManager(User("a", props.password, listOf()))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report unrelated password calls or User types`() {
    val code =
        """
        fun f(form: Form) {
            form.password("x")
            val user = User("id", "name", 3)
            builder.password("x")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
