package nl.makan1869.securityscanner.quarkus.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HardcodedSecretTest {

  private val rule = HardcodedSecret(Config.empty)

  @Test
  fun `reports ConfigProperty with literal default`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.jwt.secret", defaultValue = "changeme")
            lateinit var jwtSecret: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports ConfigProperty on constructor parameter`() {
    val code =
        """
        class A(@ConfigProperty(name = "db.password", defaultValue = "hunter2") val password: String)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports ConfigProperty without name using declaration name`() {
    val code =
        """
        class A {
            @ConfigProperty(defaultValue = "abc123")
            lateinit var apiKey: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports WithDefault in ConfigMapping`() {
    val code =
        """
        @ConfigMapping(prefix = "app")
        interface AppConfig {
            @WithDefault("admin123")
            fun adminPassword(): String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports WithDefault on nested mapping and uses WithName`() {
    val code =
        """
        @ConfigMapping(prefix = "app")
        interface AppConfig {
            interface Db {
                @WithName("password")
                @WithDefault("root")
                fun pass(): String
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report without default`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.jwt.secret")
            lateinit var jwtSecret: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report non-secret property`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.greeting", defaultValue = "hello")
            lateinit var greeting: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report ignored name`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.password.header", defaultValue = "X-Password")
            lateinit var h: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report placeholder or blank default`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.secret", defaultValue = "\${'$'}{'${'$'}'}{OTHER_SECRET}")
            lateinit var a: String
            @ConfigProperty(name = "app.token", defaultValue = "")
            lateinit var b: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report WithDefault outside ConfigMapping`() {
    val code =
        """
        interface AppConfig {
            @WithDefault("admin123")
            fun adminPassword(): String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report plain declarations handled by core rule`() {
    val code =
        """
        class A {
            val password = "hunter2"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report defaults on types that cannot hold a secret`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.llm.max-tokens", defaultValue = "4096")
            var maxTokens: Int = 0
        }
        @ConfigMapping(prefix = "app")
        interface AppConfig {
            @WithDefault("true")
            fun secretRotation(): Boolean
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report a name whose last segment is not a secret`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.webhook.secret.verify", defaultValue = "strict")
            lateinit var verify: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports property names that end in key or value after a secret segment`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "jwt.secret.key", defaultValue = "changeme")
            lateinit var key: String
            @ConfigProperty(name = "aws.secret.access.key", defaultValue = "AKIAEXAMPLE")
            lateinit var accessKey: String
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report generic types with non-secret arguments`() {
    val code =
        """
        class A {
            @ConfigProperty(name = "app.token-lifetime", defaultValue = "PT1H")
            lateinit var lifetime: Optional<Duration>
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
