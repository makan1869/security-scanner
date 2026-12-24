package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isUnqualified
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty

/**
 * Reports secrets committed to source: properties, variables and parameter defaults whose name
 * suggests a credential and that are initialised with a string literal, `@Value` placeholders with
 * a literal default for a secret property, and key or credential builders fed with literals
 * (`Keys.hmacShaKeyFor`, `SecretKeySpec`, `.password()`, `.secret()`, `.clientSecret()`). The
 * secret value is never included in the message.
 *
 * Noncompliant:
 * ```kotlin
 * val apiKey = "sk-live-1234"
 * @Value("\${app.jwt.secret:changeme}") lateinit var jwtSecret: String
 * val key = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
 * DataSourceBuilder.create().password("hunter2").build()
 * ```
 *
 * Compliant:
 * ```kotlin
 * val apiKey = System.getenv("API_KEY")
 * @Value("\${app.jwt.secret}") lateinit var jwtSecret: String
 * const val PASSWORD_PARAM = "password"
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Secrets must not be hardcoded in source code.") {

  @Configuration("Declaration names (and `@Value` placeholder keys) that denote a secret.")
  private val secretNamePattern: Regex by config(DEFAULT_SECRET_NAMES) { Regex(it) }

  @Configuration("Names that look like labels or keys rather than secret values; never reported.")
  private val ignoredNamePattern: Regex by config(DEFAULT_IGNORED_NAMES) { Regex(it) }

  override fun visitProperty(property: KtProperty) {
    super.visitProperty(property)
    checkDeclaration(property, property.name, property.initializer)
  }

  override fun visitParameter(parameter: KtParameter) {
    super.visitParameter(parameter)
    checkDeclaration(parameter, parameter.name, parameter.defaultValue)
  }

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() != "Value") return
    val text = annotationEntry.argument("value")?.constantStringValue() ?: return
    val hasSecretDefault =
        PLACEHOLDER_WITH_DEFAULT.findAll(text).any { match ->
          val (key, default) = match.destructured
          isSecretName(key) && isSecretValue(default)
        }
    if (hasSecretDefault) {
      report(
          annotationEntry,
          "@Value gives a secret property a literal default; remove the default and " +
              "inject the secret from the environment or a secret store.",
      )
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val hardcoded =
        when (expression.calleeName) {
          "hmacShaKeyFor" -> expression.argument(0)?.isLiteralBytes() == true
          "SecretKeySpec" -> expression.argument(0)?.isLiteralBytes() == true
          "password",
          "secret",
          "clientSecret" -> !expression.isUnqualified && expression.argument(0).isSecretLiteral()
          else -> false
        }
    if (hardcoded) {
      report(
          expression,
          "A credential or key is built from a literal; load it from the environment " +
              "or a secret store.",
      )
    }
  }

  private fun checkDeclaration(declaration: KtExpression, name: String?, value: KtExpression?) {
    if (name != null && isSecretName(name) && value.isSecretLiteral()) {
      report(
          declaration,
          "'$name' looks like a secret but is initialised with a literal; " +
              "load it from the environment or a secret store.",
      )
    }
  }

  private fun isSecretName(name: String): Boolean =
      secretNamePattern.matches(name) && !ignoredNamePattern.matches(name)

  private fun KtExpression?.isSecretLiteral(): Boolean =
      this?.constantStringValue()?.let(::isSecretValue) == true

  private fun isSecretValue(value: String): Boolean =
      value.isNotBlank() &&
          value.none { it.isWhitespace() } &&
          !PLACEHOLDER.matches(value) &&
          !value.startsWith("\\\$") &&
          !value.startsWith("\$")

  private companion object {
    const val DEFAULT_SECRET_NAMES =
        "(?i).*(password|passwd|pwd|secret|apikey|api_key|accesskey|access_key|privatekey|" +
            "private_key|token|credential|signingkey|jwtkey).*"

    const val DEFAULT_IGNORED_NAMES =
        "(?i).*(_param|param|_header|header|_field|field|_key_name|keyname|name|claim|attribute|" +
            "prefix|suffix|url|uri|endpoint|path|label|message|regex|pattern|type|encoder|" +
            "expiration|expiry)\$"

    val PLACEHOLDER = Regex("""\\?\$\{.*}""")
    val PLACEHOLDER_WITH_DEFAULT = Regex("""\\?\$\{([^:}]+):([^}]*)}""")
  }
}
