package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_IGNORED_NAMES
import nl.makan1869.securityscanner.psi.DEFAULT_SECRET_NAMES
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.importsFrom
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isLiteralChars
import nl.makan1869.securityscanner.psi.isSecretLiteral
import nl.makan1869.securityscanner.psi.isSecretName
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Reports secrets that the source code contains. The rule examines these items:
 * - Properties, variables and parameter defaults with a secret name and a string literal value.
 * - Key builders with literal bytes (`Keys.hmacShaKeyFor`, `SecretKeySpec`).
 * - String literals that contain a private key block.
 * - String literals in a well-known token format (AWS, GitHub, Slack, Stripe, Google API keys).
 * - Literal keystore or key passwords (`KeyStore.load`, `getKey`, `KeyManagerFactory.init`,
 *   `PBEKeySpec`).
 * - Literal JWT HMAC secrets (auth0 `Algorithm.HMAC256`, Nimbus `MACSigner`, `MACVerifier`).
 *
 * The message never contains the secret value. Read the OWASP Secrets Management Cheat Sheet. Load
 * secrets from the environment or from a secret store. The Spring rule of the same name covers
 * `@Value` defaults and `.password()` builders.
 *
 * The rule does not report a constant with a SCREAMING_CASE name and a value that spells this name
 * as a header name (`X-...`) or in camelCase. Such a constant holds the name of a header or a key,
 * for example `X_AUTH_TOKEN = "X-Auth-Token"`. The comparison ignores case and the separators `-`,
 * `_`, `.` and space. The rule still reports `val password = "password"` and `const val JWT_SECRET
 * = "jwt-secret"`, because these are weak default secrets.
 *
 * Noncompliant:
 * ```kotlin
 * val apiKey = "sk-live-1234"
 * val key = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
 * val store = keyStore.getKey("alias", "changeit".toCharArray())
 * val algorithm = Algorithm.HMAC256("my-secret")
 * ```
 *
 * Compliant:
 * ```kotlin
 * val apiKey = System.getenv("API_KEY")
 * const val PASSWORD_PARAM = "password"
 * const val X_AUTH_TOKEN = "X-Auth-Token"
 * val algorithm = Algorithm.HMAC256(System.getenv("JWT_SECRET"))
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Do not hardcode secrets in source code.") {

  @Configuration("Declaration names that denote a secret.")
  private val secretNamePattern: Regex by config(DEFAULT_SECRET_NAMES) { Regex(it) }

  @Configuration(
      "Names that look like labels or keys and not like secret values. They are never reported.",
  )
  private val ignoredNamePattern: Regex by config(DEFAULT_IGNORED_NAMES) { Regex(it) }

  override fun visitProperty(property: KtProperty) {
    super.visitProperty(property)
    checkDeclaration(property, property.name, property.initializer)
  }

  override fun visitParameter(parameter: KtParameter) {
    super.visitParameter(parameter)
    checkDeclaration(parameter, parameter.name, parameter.defaultValue)
  }

  override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
    super.visitStringTemplateExpression(expression)
    val value = expression.constantStringValue()
    val kind =
        when {
          value == null || isDeclaredSecret(expression) -> null
          PRIVATE_KEY_BLOCK.containsMatchIn(value) -> "a private key block"
          TOKEN_FORMATS.any { it.containsMatchIn(value) } -> "a token in a well-known format"
          else -> null
        }
    if (kind != null) {
      report(
          expression,
          "String literal contains $kind. Remove it from the source. Load it from a secret store.",
      )
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val hardcoded =
        when (expression.calleeName) {
          "hmacShaKeyFor",
          "SecretKeySpec" -> expression.argument(0)?.isLiteralBytes() == true
          else -> false
        }
    if (hardcoded) {
      report(
          expression,
          "The code builds a key from literal bytes. " +
              "Load it from the environment or a secret store.",
      )
    }
    literalPasswordUse(expression)?.let { use ->
      report(
          expression,
          "$use gets a literal password. Load it from the environment or a secret store.",
      )
    }
  }

  private fun isDeclaredSecret(literal: KtStringTemplateExpression): Boolean {
    val parent = literal.parent
    val name =
        when {
          parent is KtProperty && parent.initializer == literal -> parent.name
          parent is KtParameter && parent.defaultValue == literal -> parent.name
          else -> null
        }
    return name != null && denotesSecret(name)
  }

  private fun checkDeclaration(declaration: KtExpression, name: String?, value: KtExpression?) {
    val secret = name != null && denotesSecret(name) && !value.spellsName(name)
    if (secret && value.isSecretLiteral()) {
      report(
          declaration,
          "'$name' looks like a secret but has a literal value. " +
              "Load it from the environment or a secret store.",
      )
    }
  }

  // `X_KOBO_SYNCTOKEN = "x-kobo-synctoken"` is the name of a header, not a secret.
  private fun KtExpression?.spellsName(name: String): Boolean =
      CONSTANT_NAME.matches(name) &&
          this?.constantStringValue()?.takeIf { NAME_FORM.containsMatchIn(it) }?.normalizedName() ==
              name.normalizedName()

  private fun String.normalizedName(): String = lowercase().filterNot { it in NAME_SEPARATORS }

  private fun denotesSecret(name: String): Boolean =
      isSecretName(name, secretNamePattern, ignoredNamePattern)

  private companion object {
    const val NAME_SEPARATORS = "-_. "
    val CONSTANT_NAME = Regex("[A-Z][A-Z0-9]*(_[A-Z0-9]+)+|[A-Z][A-Z0-9]+")
    // A header name such as "X-Auth-Token" or a camelCase key such as "apiKey".
    val NAME_FORM = Regex("^[Xx]-|[a-z][A-Z]")
    val PRIVATE_KEY_BLOCK = Regex("-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
    val TOKEN_FORMATS =
        listOf(
            Regex("\\bAKIA[0-9A-Z]{16}\\b"),
            Regex("\\bgh[pousr]_[A-Za-z0-9]{36,}"),
            Regex("\\bxox[abposr]-[A-Za-z0-9-]{10,}"),
            Regex("\\bsk_live_[A-Za-z0-9]{16,}"),
            Regex("\\bAIza[0-9A-Za-z_-]{35}"),
        )
  }
}

private val HMAC_ALGORITHMS = setOf("HMAC256", "HMAC384", "HMAC512")
private val KEY_STORE_NAME = Regex("(?i).*(keystore|ks|store).*")
private const val KEY_STORE_TYPE = "java.security.KeyStore"
private const val KEY_MANAGER_TYPE = "javax.net.ssl.KeyManagerFactory"
private val KEY_MANAGER_NAME = Regex("(?i).*(kmf|keymanager).*")

private fun literalPasswordUse(call: KtCallExpression): String? {
  val name = call.calleeName
  val receiver = call.receiverName.orEmpty()
  val file = call.containingKtFile
  val literalChars = call.argument(1)?.isLiteralChars() == true
  return when {
    name == "PBEKeySpec" && call.argument(0)?.isLiteralChars() == true -> "PBEKeySpec"
    name == "load" || name == "getKey" ->
        "KeyStore.$name()"
            .takeIf {
              literalChars && (KEY_STORE_NAME.matches(receiver) || file.importsFrom(KEY_STORE_TYPE))
            }
    name == "init" ->
        "KeyManagerFactory.init()"
            .takeIf {
              literalChars &&
                  (KEY_MANAGER_NAME.matches(receiver) || file.importsFrom(KEY_MANAGER_TYPE))
            }
    else -> literalJwtSecretUse(call, name, receiver)
  }
}

private fun literalJwtSecretUse(call: KtCallExpression, name: String?, receiver: String): String? {
  val literal = call.argument(0).isLiteralSecret()
  return when {
    name in HMAC_ALGORITHMS && receiver == "Algorithm" && literal -> "Algorithm.$name()"
    (name == "MACSigner" || name == "MACVerifier") && literal -> "$name()"
    else -> null
  }
}

private fun KtExpression?.isLiteralSecret(): Boolean =
    this != null && (isSecretLiteral() || isLiteralBytes())
