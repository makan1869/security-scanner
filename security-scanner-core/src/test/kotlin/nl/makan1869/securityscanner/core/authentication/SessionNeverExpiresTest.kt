package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SessionNeverExpiresTest {

  private val rule = SessionNeverExpires(Config.empty)

  @Test
  fun `reports sessions that never expire or live too long`() {
    val code =
        """
        fun a(session: HttpSession, request: HttpServletRequest) {
            session.setMaxInactiveInterval(-1)
            session.setMaxInactiveInterval(0)
            session.setMaxInactiveInterval(60 * 60 * 48)
            session.maxInactiveInterval = -1
            request.session.maxInactiveInterval = 0
            request.getSession().setMaxInactiveInterval(Int.MAX_VALUE)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(5)
  }

  @Test
  fun `reports default intervals of session repositories`() {
    val code =
        """
        fun a(repository: SessionRepository) {
            repository.setDefaultMaxInactiveInterval(Duration.ZERO)
            repository.setDefaultMaxInactiveInterval(Duration.ofSeconds(-1))
            repository.setDefaultMaxInactiveInterval(Duration.ofDays(30))
            repository.setDefaultMaxInactiveInterval(-1)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `does not report reasonable or non-literal timeouts`() {
    val code =
        """
        fun a(session: HttpSession, repository: SessionRepository, n: Int, other: Foo) {
            session.setMaxInactiveInterval(1800)
            session.setMaxInactiveInterval(n)
            session.maxInactiveInterval = 86400
            repository.setDefaultMaxInactiveInterval(Duration.ofMinutes(30))
            repository.setDefaultMaxInactiveInterval(Duration.ofDays(1))
            other.setMaxInactiveInterval(-1)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `uses the configured maximum`() {
    val code =
        """
        fun a(session: HttpSession) { session.setMaxInactiveInterval(1800) }
        """
            .trimIndent()
    assertThat(SessionNeverExpires(TestConfig("maximumSeconds" to 600)).lint(code, compile = false))
        .hasSize(1)
  }
}
