package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class DeprecatedOAuth2GrantTest {

  private val rule = DeprecatedOAuth2Grant(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports password and implicit grant constants`() {
    val code =
        """
        val a = ClientRegistration.withRegistrationId("a").authorizationGrantType(AuthorizationGrantType.PASSWORD)
        val b = RegisteredClient.withId("b").authorizationGrantType(AuthorizationGrantType.IMPLICIT)
        val c = org.springframework.security.oauth2.core.AuthorizationGrantType.PASSWORD
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `reports literal grant names`() {
    val code =
        """
        val a = builder.authorizationGrantType("password")
        val b = AuthorizationGrantType("implicit")
        val c = clients.authorizedGrantTypes("authorization_code", "password")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `does not report safe grants or look alikes`() {
    val code =
        """
        val a = builder.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        val b = builder.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        val c = builder.authorizationGrantType("authorization_code")
        val d = Other.PASSWORD
        val e = form.field("password")
        val f = Mode.IMPLICIT
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
