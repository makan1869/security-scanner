package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isInImport
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Reports Spring Security password encoders that do not protect stored passwords: plain text
 * (`NoOpPasswordEncoder`, `{noop}`), fast unsalted or legacy digests (`StandardPasswordEncoder`,
 * `Md4PasswordEncoder`, `MessageDigestPasswordEncoder`, `LdapShaPasswordEncoder` and the matching
 * `DelegatingPasswordEncoder` ids), `User.withDefaultPasswordEncoder()`, and a
 * `BCryptPasswordEncoder` with a literal strength below `minimumBcryptStrength`.
 *
 * Noncompliant:
 * ```kotlin
 * fun encoder(): PasswordEncoder = NoOpPasswordEncoder.getInstance()
 * fun legacy(): PasswordEncoder = StandardPasswordEncoder("secret")
 * fun weakBcrypt(): PasswordEncoder = BCryptPasswordEncoder(4)
 * val stored = "{noop}changeme"
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun encoder(): PasswordEncoder = BCryptPasswordEncoder()
 * fun delegating(): PasswordEncoder = PasswordEncoderFactories.createDelegatingPasswordEncoder()
 * ```
 */
class WeakPasswordEncoder(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Password encoders must be strong, adaptive hashes.") {

  @Configuration("Minimum accepted literal BCrypt strength (log rounds).")
  private val minimumBcryptStrength: Int by config(DEFAULT_MINIMUM_BCRYPT_STRENGTH)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    when {
      name in WEAK_ENCODERS ->
          report(expression, "$name is not a safe password hash; use BCrypt, Argon2 or SCrypt.")
      name == "withDefaultPasswordEncoder" ->
          report(
              expression,
              "User.withDefaultPasswordEncoder() is unsafe for production; encode with a " +
                  "BCryptPasswordEncoder instead.",
          )
      name == "BCryptPasswordEncoder" -> checkBcryptStrength(expression)
    }
  }

  override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
    super.visitSimpleNameExpression(expression)
    if (expression.getReferencedName() == "NoOpPasswordEncoder" && !expression.isInImport()) {
      report(
          expression,
          "NoOpPasswordEncoder stores passwords in plain text; use a BCryptPasswordEncoder.",
      )
    }
  }

  override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
    super.visitStringTemplateExpression(expression)
    val start = (expression.entries.firstOrNull() as? KtLiteralStringTemplateEntry)?.text
    val prefix = start?.let { text -> WEAK_ID_PREFIXES.firstOrNull { text.startsWith(it) } }
    if (prefix != null) {
      report(
          expression,
          "Password id '$prefix' selects a plain-text or fast-hash encoder; " +
              "store passwords as {bcrypt} or {argon2} hashes.",
      )
    }
  }

  private fun checkBcryptStrength(call: KtCallExpression) {
    val strength =
        call.argumentExpressions.firstNotNullOfOrNull {
          (it as? KtConstantExpression)?.text?.toIntOrNull()
        }
    if (strength != null && strength < minimumBcryptStrength) {
      report(
          call,
          "BCrypt strength $strength is below the minimum of $minimumBcryptStrength; " +
              "raise it or use the default.",
      )
    }
  }

  private companion object {
    const val DEFAULT_MINIMUM_BCRYPT_STRENGTH = 10

    val WEAK_ENCODERS =
        setOf(
            "StandardPasswordEncoder",
            "Md4PasswordEncoder",
            "MessageDigestPasswordEncoder",
            "LdapShaPasswordEncoder",
        )

    val WEAK_ID_PREFIXES =
        listOf("{noop}", "{MD5}", "{MD4}", "{SHA-1}", "{SHA-256}", "{sha256}", "{ldap}")
  }
}
