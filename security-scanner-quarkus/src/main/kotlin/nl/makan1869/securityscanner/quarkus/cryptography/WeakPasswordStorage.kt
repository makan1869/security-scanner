package nl.makan1869.securityscanner.quarkus.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports weak password storage with Quarkus Security. The rule reports a quarkus-security-jpa
 * `@Password(PasswordType.CLEAR)` field, which stores the password in plain text. It also reports
 * `BcryptUtil.bcryptHash(password, iterationCount)` with a literal iteration count below
 * `minimumIterationCount` (default 10).
 *
 * Noncompliant:
 * ```kotlin
 * @Password(PasswordType.CLEAR)
 * var password: String = ""
 *
 * val hash = BcryptUtil.bcryptHash(password, 4)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @Password
 * var password: String = ""
 *
 * val hash = BcryptUtil.bcryptHash(password)
 * ```
 */
class WeakPasswordStorage(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Store passwords as strong, adaptive hashes.",
    ) {

  @Configuration("Minimum accepted literal BCrypt iteration count (log rounds).")
  private val minimumIterationCount: Int by config(DEFAULT_MINIMUM_ITERATION_COUNT)

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() != "Password") return
    val type = annotationEntry.argument("value")?.unwrapParentheses()
    val name =
        (type as? KtDotQualifiedExpression)?.selectorName
            ?: (type as? KtNameReferenceExpression)?.getReferencedName()
    if (name == "CLEAR") {
      report(
          annotationEntry,
          "@Password(PasswordType.CLEAR) stores passwords in plain text. Use the default " +
              "modular crypt format (bcrypt) instead.",
      )
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName != "bcryptHash" || expression.receiverName != "BcryptUtil") return
    val count =
        (expression.argument(1, "iterationCount") as? KtConstantExpression)
            ?.text
            ?.replace("_", "")
            ?.toIntOrNull()
    if (count != null && count < minimumIterationCount) {
      report(
          expression,
          "BCrypt iteration count $count is below the minimum of $minimumIterationCount. " +
              "Raise it. Alternatively, use the default.",
      )
    }
  }

  private companion object {
    const val DEFAULT_MINIMUM_ITERATION_COUNT = 10
  }
}
