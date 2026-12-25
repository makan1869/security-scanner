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
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Reports Spring Security password encoders that do not protect stored passwords. These are plain
 * text (`NoOpPasswordEncoder`, `{noop}`), fast or legacy digests (`StandardPasswordEncoder`,
 * `Md4PasswordEncoder`, `MessageDigestPasswordEncoder`, `LdapShaPasswordEncoder` and the matching
 * `DelegatingPasswordEncoder` ids) and `User.withDefaultPasswordEncoder()`.
 *
 * The rule also reports weak work factors in integer literals. It reports a `BCryptPasswordEncoder`
 * strength below `minimumBcryptStrength`. The rule checks `Pbkdf2PasswordEncoder(secret,
 * saltLength, iterations, algorithm)` against `minimumPbkdf2Iterations`. It checks
 * `Argon2PasswordEncoder(saltLength, hashLength, parallelism, memory, iterations)` against
 * `minimumArgon2Memory` (KiB) and `minimumArgon2Iterations`.
 *
 * It checks `SCryptPasswordEncoder(cpuCost, memoryCost, parallelization, keyLength, saltLength)`
 * against `minimumScryptCpuCost`. The rule only checks calls that have all positional arguments. It
 * does not report the `defaultsForSpringSecurity` factory methods. See the OWASP Password Storage
 * Cheat Sheet for the recommended work factors.
 *
 * Noncompliant:
 * ```kotlin
 * fun encoder(): PasswordEncoder = NoOpPasswordEncoder.getInstance()
 * fun legacy(): PasswordEncoder = StandardPasswordEncoder("secret")
 * fun weakBcrypt(): PasswordEncoder = BCryptPasswordEncoder(4)
 * fun weakPbkdf2(): PasswordEncoder = Pbkdf2PasswordEncoder("", 16, 1000, 256)
 * val stored = "{noop}changeme"
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun encoder(): PasswordEncoder = BCryptPasswordEncoder()
 * fun delegating(): PasswordEncoder = PasswordEncoderFactories.createDelegatingPasswordEncoder()
 * fun argon(): PasswordEncoder = Argon2PasswordEncoder(16, 32, 1, 19456, 2)
 * ```
 */
class WeakPasswordEncoder(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Use strong, adaptive hashes as password encoders.") {

  @Configuration("Minimum BCrypt strength (log rounds) in a literal.")
  private val minimumBcryptStrength: Int by config(DEFAULT_MINIMUM_BCRYPT_STRENGTH)

  @Configuration("Minimum PBKDF2 iteration count in a literal.")
  private val minimumPbkdf2Iterations: Int by config(DEFAULT_MINIMUM_PBKDF2_ITERATIONS)

  @Configuration("Minimum Argon2 memory cost in a literal, in KiB.")
  private val minimumArgon2Memory: Int by config(DEFAULT_MINIMUM_ARGON2_MEMORY)

  @Configuration("Minimum Argon2 iteration count in a literal.")
  private val minimumArgon2Iterations: Int by config(DEFAULT_MINIMUM_ARGON2_ITERATIONS)

  @Configuration("Minimum SCrypt CPU cost (N) in a literal.")
  private val minimumScryptCpuCost: Int by config(DEFAULT_MINIMUM_SCRYPT_CPU_COST)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    when {
      name in WEAK_ENCODERS ->
          report(expression, "$name is not a safe password hash. Use BCrypt, Argon2 or SCrypt.")
      name == "withDefaultPasswordEncoder" ->
          report(
              expression,
              "User.withDefaultPasswordEncoder() is unsafe for production. Encode with a " +
                  "BCryptPasswordEncoder instead.",
          )
      name == "BCryptPasswordEncoder" -> checkBcryptStrength(expression)
      name == "Pbkdf2PasswordEncoder" ->
          checkParameters(expression, PBKDF2_ARGUMENTS) {
            check("PBKDF2 iterations", it[PBKDF2_ITERATIONS], minimumPbkdf2Iterations)
          }
      name == "Argon2PasswordEncoder" ->
          checkParameters(expression, ARGON2_ARGUMENTS) {
            check("Argon2 memory (KiB)", it[ARGON2_MEMORY], minimumArgon2Memory)
            check("Argon2 iterations", it[ARGON2_ITERATIONS], minimumArgon2Iterations)
          }
      name == "SCryptPasswordEncoder" ->
          checkParameters(expression, SCRYPT_ARGUMENTS) {
            check("SCrypt CPU cost", it[SCRYPT_CPU_COST], minimumScryptCpuCost)
          }
    }
  }

  override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
    super.visitSimpleNameExpression(expression)
    if (expression.getReferencedName() == "NoOpPasswordEncoder" && !expression.isInImport()) {
      report(
          expression,
          "NoOpPasswordEncoder stores passwords in plain text. Use a BCryptPasswordEncoder.",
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
          "Password id '$prefix' selects a plain-text or fast-hash encoder. " +
              "Store passwords as {bcrypt} or {argon2} hashes.",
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
          "BCrypt strength $strength is below the minimum of $minimumBcryptStrength. " +
              "Raise it. Alternatively, use the default.",
      )
    }
  }

  private fun checkParameters(
      call: KtCallExpression,
      argumentCount: Int,
      checks: ParameterChecker.(List<Int?>) -> Unit,
  ) {
    val arguments = call.valueArguments
    if (arguments.size != argumentCount || arguments.any { it.isNamed() }) return
    val values = arguments.map { integerLiteral(it.getArgumentExpression()) }
    ParameterChecker(call).checks(values)
  }

  private fun integerLiteral(expression: KtExpression?): Int? =
      (expression as? KtConstantExpression)?.text?.replace("_", "")?.toIntOrNull()

  private inner class ParameterChecker(private val call: KtCallExpression) {
    fun check(parameter: String, value: Int?, minimum: Int) {
      if (value != null && value < minimum) {
        report(
            call,
            "$parameter $value is below the minimum of $minimum. Increase it. " +
                "Alternatively, use the defaultsForSpringSecurity factory.",
        )
      }
    }
  }

  private companion object {
    const val DEFAULT_MINIMUM_BCRYPT_STRENGTH = 10
    const val DEFAULT_MINIMUM_PBKDF2_ITERATIONS = 600_000
    const val DEFAULT_MINIMUM_ARGON2_MEMORY = 19_456
    const val DEFAULT_MINIMUM_ARGON2_ITERATIONS = 2
    const val DEFAULT_MINIMUM_SCRYPT_CPU_COST = 65_536
    const val PBKDF2_ARGUMENTS = 4
    const val PBKDF2_ITERATIONS = 2
    const val ARGON2_MEMORY = 3
    const val ARGON2_ITERATIONS = 4
    const val SCRYPT_CPU_COST = 0
    const val ARGON2_ARGUMENTS = 5
    const val SCRYPT_ARGUMENTS = 5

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
