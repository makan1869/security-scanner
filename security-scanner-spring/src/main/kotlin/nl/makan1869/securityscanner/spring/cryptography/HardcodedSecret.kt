package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_IGNORED_NAMES
import nl.makan1869.securityscanner.psi.DEFAULT_SECRET_NAMES
import nl.makan1869.securityscanner.psi.annotatesNonSecretType
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.chainNames
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isSecretConfigKey
import nl.makan1869.securityscanner.psi.isSecretLiteral
import nl.makan1869.securityscanner.psi.isSecretValue
import nl.makan1869.securityscanner.psi.isUnqualified
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports secrets that the code of a Spring application contains. The rule reports `@Value`
 * placeholders with a literal default for a secret property. It also reports builder calls that
 * receive literals (`.password()`, `.secret()`, `.clientSecret()`, as on `DataSourceBuilder` of
 * Spring Boot and `RegisteredClient` of Spring Authorization Server). The rule
 * `HardcodedInMemoryUser` covers passwords in `User` and in-memory user builder chains. The message
 * never contains the secret value.
 *
 * The last segment of a placeholder key decides if the key denotes a secret. In
 * `app.webhook.secret.verify`, the last segment is `verify`, so the rule does not report it. If the
 * last segment is `key` or `value`, the segment before it also counts. The rule does not report a
 * default for a declaration with a type that cannot hold a secret, for example `Int` or `Duration`.
 *
 * Noncompliant:
 * ```kotlin
 * @Value("\${app.jwt.secret:changeme}") lateinit var jwtSecret: String
 * @Value("\${app.jwt.secret.key:changeme}") lateinit var jwtKey: String
 * DataSourceBuilder.create().password("hunter2").build()
 * RegisteredClient.withId("x").clientSecret("{noop}secret").build()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @Value("\${app.jwt.secret}") lateinit var jwtSecret: String
 * @Value("\${app.webhook.secret.verify:strict}") lateinit var verifyMode: String
 * @Value("\${app.llm.max-tokens:4096}") val maxTokens: Int
 * DataSourceBuilder.create().password(env.getRequiredProperty("db.password")).build()
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Do not hardcode secrets in source code.") {

  @Configuration("`@Value` placeholder keys that denote a secret.")
  private val secretNamePattern: Regex by config(DEFAULT_SECRET_NAMES) { Regex(it) }

  @Configuration(
      "Names that look like labels or keys and not like secret values. They are never reported.",
  )
  private val ignoredNamePattern: Regex by config(DEFAULT_IGNORED_NAMES) { Regex(it) }

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (
        annotationEntry.shortName?.asString() != "Value" || annotationEntry.annotatesNonSecretType()
    ) {
      return
    }
    val text = annotationEntry.argument("value")?.constantStringValue() ?: return
    val hasSecretDefault =
        PLACEHOLDER_WITH_DEFAULT.findAll(text).any { match ->
          val (key, default) = match.destructured
          isSecretConfigKey(key, secretNamePattern, ignoredNamePattern) && isSecretValue(default)
        }
    if (hasSecretDefault) {
      report(
          annotationEntry,
          "@Value gives a secret property a literal default. Remove the default. " +
              "Inject the secret from the environment or a secret store.",
      )
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val hardcoded =
        name in SECRET_BUILDER_METHODS &&
            !expression.isUnqualified &&
            expression.argument(0).isSecretLiteral() &&
            !(name == "password" && expression.isInUserBuilderChain())
    if (hardcoded) {
      report(
          expression,
          "The code builds a credential from a literal. Load it from the environment " +
              "or a secret store.",
      )
    }
  }

  // Mirrors the chain detection of HardcodedInMemoryUser, which reports these calls itself.
  private fun KtCallExpression.isInUserBuilderChain(): Boolean {
    val names = chainNames
    return names.any { it in USER_BUILDER_STARTS } || "builder" in names && "User" in names
  }

  private companion object {
    val SECRET_BUILDER_METHODS = setOf("password", "secret", "clientSecret")
    val USER_BUILDER_STARTS = setOf("withUsername", "withDefaultPasswordEncoder", "withUser")
    val PLACEHOLDER_WITH_DEFAULT = Regex("""\\?\$\{([^:}]+):([^}]*)}""")
  }
}
