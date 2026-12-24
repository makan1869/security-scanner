package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureOAuth2RedirectUriTest {

  private val rule = InsecureOAuth2RedirectUri(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports wildcard and http redirect uris`() {
    val code =
        """
        fun f(builder: RegisteredClient.Builder) {
            builder.redirectUri("https://app.example.com/*")
            builder.redirectUri("http://app.example.com/callback")
            builder.postLogoutRedirectUri("http://app.example.com/")
            builder.redirectUris { it.add("http://app.example.com/cb") }
            builder.redirectUris { uris -> uris.add("https://*.example.com/cb") }
            client.redirectUris.add("http://evil.example.com")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(6)
  }

  @Test
  fun `does not report exact https or local redirect uris`() {
    val code =
        """
        fun f(builder: RegisteredClient.Builder, uri: String) {
            builder.redirectUri("https://app.example.com/callback")
            builder.redirectUri("http://localhost:8080/callback")
            builder.redirectUri("http://127.0.0.1/callback")
            builder.redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            builder.redirectUri("myapp://callback")
            builder.redirectUri(uri)
            builder.redirectUri("http://${'$'}{host}/cb")
            list.add("http://example.com")
            builder.redirectUris { it.add(uri) }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
