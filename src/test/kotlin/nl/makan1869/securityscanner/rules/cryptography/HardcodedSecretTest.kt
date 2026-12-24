package nl.makan1869.securityscanner.rules.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HardcodedSecretTest {

  private val rule = HardcodedSecret(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports secret-named properties, variables and parameter defaults`() {
    val code =
        """
        class Config(val dbPassword: String = "hunter2") {
            private val apiKey = "sk-live-1234"
            fun connect() {
                val clientSecret = "abc123"
            }
        }
        const val JWT_TOKEN = "eyJhbGciOi"
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `reports Value with a literal default and does not print the secret`() {
    val code =
        """
        class C(@Value("\${'$'}{app.jwt.secret:changeme}") val s: String)
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A04:2025]").doesNotContain("changeme")
  }

  @Test
  fun `reports key and credential builders fed with literals`() {
    val code =
        """
        val a = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
        val b = SecretKeySpec("0123456789abcdef".toByteArray(), "AES")
        val c = DataSourceBuilder.create().password("hunter2").build()
        val d = RegisteredClient.withId("x").clientSecret("{noop}secret").build()
        val e = User.builder().secret("abc")
        val f = Keys.hmacShaKeyFor(Decoders.BASE64.decode("c2VjcmV0c2VjcmV0"))
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(6)
  }

  @Test
  fun `does not report secrets from the environment or placeholders`() {
    val code =
        """
        val apiKey = System.getenv("API_KEY")
        val password = ""
        val token = "\${'$'}{app.token}"
        val secret = "\${'$'}{app.secret}"
        class C(@Value("\${'$'}{app.jwt.secret}") val a: String, @Value("\${'$'}{app.jwt.secret:}") val b: String)
        val c = Keys.hmacShaKeyFor(keyBytes)
        val d = SecretKeySpec(bytes, "AES")
        val e = builder.password(passwordFromVault)
        val f = builder.password("")
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `does not report label-like names, non-secret names or prose`() {
    val code =
        """
        const val PASSWORD_PARAM = "password"
        const val TOKEN_HEADER = "X-Auth-Token"
        const val PASSWORD_FIELD = "pwd"
        const val API_KEY_NAME = "apiKey"
        val tokenUrl = "https://example.com/token"
        val passwordMessage = "Enter a password"
        val title = "hello"
        val secretHint = "this is a hint"
        val a = "{noop}x".password
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `respects a configured name pattern`() {
    val custom = HardcodedSecret(TestConfig("secretNamePattern" to "(?i).*pin.*"))
    val code =
        """
        val pin = "1234"
        val password = "x"
        """
            .trimIndent()
    assertThat(custom.lint(code, compile = false)).hasSize(1)
  }
}
