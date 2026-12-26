package nl.makan1869.securityscanner.core.cryptography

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
  fun `does not print the secret`() {
    val findings = rule.lint("""val apiKey = "sk-live-1234" """, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A04:2025]").doesNotContain("sk-live-1234")
  }

  @Test
  fun `does not report Spring-only patterns`() {
    val code =
        """
        class C(@Value("\${'$'}{app.jwt.secret:changeme}") val s: String)
        val c = DataSourceBuilder.create().password("hunter2").build()
        val d = RegisteredClient.withId("x").clientSecret("{noop}secret").build()
        val e = User.builder().secret("abc")
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports key builders fed with literal bytes`() {
    val code =
        """
        val a = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
        val b = SecretKeySpec("0123456789abcdef".toByteArray(), "AES")
        val c = Keys.hmacShaKeyFor(Decoders.BASE64.decode("c2VjcmV0c2VjcmV0"))
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `does not report secrets from the environment or placeholders`() {
    val code =
        """
        val apiKey = System.getenv("API_KEY")
        val password = ""
        val token = "\${'$'}{app.token}"
        val secret = "\${'$'}{app.secret}"
        val c = Keys.hmacShaKeyFor(keyBytes)
        val d = SecretKeySpec(bytes, "AES")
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

  @Test
  fun `reports private key blocks and well-known token formats`() {
    val code =
        """
        val a = "-----BEGIN RSA PRIVATE KEY-----abc"
        val b = "AKIAABCDEFGHIJKLMNOP"
        val c = "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
        val d = "xoxb-1234567890-abcdef"
        val e = "sk_live_abcdefghijklmnop1234"
        val f = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(6)
  }

  @Test
  fun `does not report ordinary strings or a secret-named property twice`() {
    val code =
        """
        val a = "-----BEGIN PUBLIC KEY-----abc"
        val b = "AKIA is a prefix"
        val apiToken = "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports literal keystore and key passwords`() {
    val code =
        """
        fun a(keyStore: KeyStore, kmf: KeyManagerFactory) {
            keyStore.load(stream, "changeit".toCharArray())
            keyStore.getKey("alias", "changeit".toCharArray())
            kmf.init(keyStore, "changeit".toCharArray())
            PBEKeySpec("changeit".toCharArray(), salt, 1000, 256)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `does not report keystore passwords that are not literal`() {
    val code =
        """
        fun a(keyStore: KeyStore, kmf: KeyManagerFactory, pwd: CharArray) {
            keyStore.load(stream, pwd)
            keyStore.getKey("alias", "".toCharArray())
            kmf.init(keyStore, System.getenv("P").toCharArray())
            props.load(stream, "x".toCharArray())
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports literal JWT HMAC secrets`() {
    val code =
        """
        fun a() {
            Algorithm.HMAC256("secret")
            Algorithm.HMAC384("secret")
            Algorithm.HMAC512("secret".toByteArray())
            MACSigner("0123456789abcdef0123456789abcdef")
            MACVerifier("0123456789abcdef0123456789abcdef")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(5)
  }

  @Test
  fun `does not report JWT HMAC secrets from the environment`() {
    val code =
        """
        fun a() {
            Algorithm.HMAC256(System.getenv("S"))
            Algorithm.HMAC256("${'$'}{jwt.secret}")
            MACSigner(secret)
            Other.HMAC256("secret")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report names that describe a secret but do not hold it`() {
    val code =
        """
        const val TOKEN_LIMIT_FINISH_REASON = "max_tokens"
        const val PASSWORD_MIN_LENGTH = "8"
        val tokenTtl = "PT1H"
        val secretCacheSize = "512"
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `ignores a suffix only at the start of a word`() {
    val code =
        """
        const val GCP_CREDENTIALS_SERVICE_ACCOUNT = "c2VydmljZV9hY2NvdW50"
        val credentialsServiceAccount = "c2VydmljZV9hY2NvdW50"
        const val TOKEN_COUNT = "5"
        val maxTokenCount = "5"
        val tokenTimeout = "30"
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(2)
  }

  @Test
  fun `does not report a value that spells its own name`() {
    val code =
        """
        object KoboHeaders {
            const val X_KOBO_SYNCTOKEN = "x-kobo-synctoken"
        }
        object SecuritySchemes {
            const val API_KEY = "apiKey"
        }
        const val SESSION_TOKEN = "sessionToken"
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports a value that only resembles its name`() {
    val code =
        """
        const val API_KEY = "apiKey123"
        val password = "password1"
        val dbPassword = "password"
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(3)
  }

  @Test
  fun `reports weak default secrets that equal their name`() {
    val code =
        """
        val secret = "secret"
        val password = "password"
        val jwtSecret = "jwt-secret"
        fun connect(password: String = "password") = Unit
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }

  @Test
  fun `reports weak default secrets in constants that equal their name`() {
    val code =
        """
        const val JWT_SECRET = "jwt-secret"
        const val DEFAULT_PASSWORD = "default_password"
        const val ADMIN_PASSWORD = "admin-password"
        const val PASSWORD = "password"
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(4)
  }
}
