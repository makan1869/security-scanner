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
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isSecretLiteral
import nl.makan1869.securityscanner.psi.isSecretName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty

/**
 * Reports secrets committed to source: properties, variables and parameter defaults whose name
 * suggests a credential and that are initialised with a string literal, and key builders fed with
 * literal bytes (`Keys.hmacShaKeyFor`, `SecretKeySpec`). The secret value is never included in the
 * message. Spring specifics (`@Value` defaults, `.password()` builders) are covered by the Spring
 * rule of the same name.
 *
 * Noncompliant:
 * ```kotlin
 * val apiKey = "sk-live-1234"
 * val key = Keys.hmacShaKeyFor("my-secret-key-my-secret-key-123456".toByteArray())
 * ```
 *
 * Compliant:
 * ```kotlin
 * val apiKey = System.getenv("API_KEY")
 * const val PASSWORD_PARAM = "password"
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Secrets must not be hardcoded in source code.") {

  @Configuration("Declaration names that denote a secret.")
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
          "A key is built from literal bytes; load it from the environment " + "or a secret store.",
      )
    }
  }

  private fun checkDeclaration(declaration: KtExpression, name: String?, value: KtExpression?) {
    if (name != null && denotesSecret(name) && value.isSecretLiteral()) {
      report(
          declaration,
          "'$name' looks like a secret but is initialised with a literal; " +
              "load it from the environment or a secret store.",
      )
    }
  }

  private fun denotesSecret(name: String): Boolean =
      isSecretName(name, secretNamePattern, ignoredNamePattern)
}
