package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HardcodedSecretTest {

  private val rule = HardcodedSecret(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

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
  fun `reports builders fed with literal secrets`() {
    val code =
        """
        val a = DataSourceBuilder.create().password("hunter2").build()
        val b = RegisteredClient.withId("x").clientSecret("{noop}secret").build()
        val c = User.builder().secret("abc")
        val d = RegisteredClient.withId("x").secret("abc")
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `leaves passwords in user builder chains to HardcodedInMemoryUser`() {
    val code =
        """
        val a = User.withUsername("admin").password("secret").build()
        val b = User.builder().username("a").password("secret").build()
        val c = auth.inMemoryAuthentication().withUser("admin").password("secret")
        val d = User.withDefaultPasswordEncoder().password("secret")
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `does not report placeholders, non-literals or unrelated Value defaults`() {
    val code =
        """
        class C(
            @Value("\${'$'}{app.jwt.secret}") val a: String,
            @Value("\${'$'}{app.jwt.secret:}") val b: String,
            @Value("\${'$'}{app.page.size:20}") val c: String,
            @Value("\${'$'}{app.token.header:X-Token}") val d: String,
        )
        val e = builder.password(passwordFromVault)
        val f = builder.password("")
        val g = password("hunter2")
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `does not report plain JVM patterns`() {
    val code =
        """
        val apiKey = "sk-live-1234"
        val a = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
        val b = SecretKeySpec("0123456789abcdef".toByteArray(), "AES")
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `respects a configured name pattern`() {
    val custom = HardcodedSecret(TestConfig("secretNamePattern" to "(?i).*pin.*"))
    val code =
        """
        class C(
            @Value("\${'$'}{app.pin:1234}") val a: String,
            @Value("\${'$'}{app.password:x}") val b: String,
        )
        """
            .trimIndent()
    assertThat(custom.lint(code, compile = false)).hasSize(1)
  }
}
