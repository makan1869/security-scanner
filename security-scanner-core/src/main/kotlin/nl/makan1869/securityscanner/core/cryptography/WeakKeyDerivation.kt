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
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.literalIntValue
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports weak password hashing parameters. The rule checks `PBEKeySpec` with an iteration count
 * below `minimumIterations`. It checks `PBEKeySpec` and `PBEParameterSpec` with a literal salt. It
 * checks `BCrypt.hashpw` with a literal salt string, and `BCrypt.gensalt(n)` with a cost below
 * `minimumBcryptCost`. A salt is literal when it comes from `"..".toByteArray()`, `byteArrayOf(..)`
 * or a `ByteArray(n)` that the function never fills.
 *
 * The default iteration count is for PBKDF2-HMAC-SHA256. See the OWASP Password Storage Cheat
 * Sheet. Use a random salt for each password. Use a high work factor.
 *
 * Noncompliant:
 * ```kotlin
 * val spec = PBEKeySpec(password, "static-salt".toByteArray(), 10000, 256)
 * val hash = BCrypt.hashpw(password, "${'$'}2a${'$'}10${'$'}abcdefghijklmnopqrstuu")
 * val salt = BCrypt.gensalt(4)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
 * val spec = PBEKeySpec(password, salt, 600000, 256)
 * val bcryptSalt = BCrypt.gensalt(12)
 * ```
 */
class WeakKeyDerivation(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Use random salts and a high work factor for password hashing.",
    ) {

  @Configuration("Minimum number of PBKDF2 iterations.")
  private val minimumIterations: Int by config(DEFAULT_ITERATIONS)

  @Configuration("Minimum BCrypt cost factor.")
  private val minimumBcryptCost: Int by config(DEFAULT_BCRYPT_COST)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    when {
      expression.calleeName == "PBEKeySpec" -> {
        checkSalt(expression, expression.argument(1))
        val iterations = expression.argument(2)?.literalIntValue()
        if (iterations != null && iterations < minimumIterations) {
          report(
              expression,
              "$iterations iterations are too few. Use at least $minimumIterations.",
          )
        }
      }
      expression.calleeName == "PBEParameterSpec" -> {
        checkSalt(expression, expression.argument(0))
      }
      expression.isStaticCall("BCrypt", "hashpw") -> {
        val salt = expression.argument(1)?.let { it.resolveLocalValue().constantStringValue() }
        if (salt != null) {
          report(
              expression,
              "The BCrypt salt is a literal. Use BCrypt.gensalt() for each password.",
          )
        }
      }
      expression.isStaticCall("BCrypt", "gensalt") -> {
        val cost = expression.argument(0)?.literalIntValue()
        if (cost != null && cost < minimumBcryptCost) {
          report(expression, "BCrypt cost $cost is too low. Use at least $minimumBcryptCost.")
        }
      }
    }
  }

  private fun checkSalt(call: KtCallExpression, salt: KtExpression?) {
    if (salt != null && isStaticSalt(salt)) {
      report(call, "The salt is a constant. Generate a random salt with SecureRandom.")
    }
  }

  private fun isStaticSalt(salt: KtExpression): Boolean {
    val value = salt.resolveLocalValue().unwrapParentheses()
    return when {
      value.isLiteralBytes() -> true
      value is KtCallExpression && value.isEmptyByteArray() -> !isFilledLater(salt)
      else -> false
    }
  }

  private fun KtCallExpression.isEmptyByteArray(): Boolean =
      calleeName == "ByteArray" && valueArguments.size == 1 && lambdaArguments.isEmpty()

  private fun isFilledLater(salt: KtExpression): Boolean {
    val reference = salt.unwrapParentheses() as? KtNameReferenceExpression ?: return false
    val function = reference.getParentOfType<KtNamedFunction>(strict = true)
    val uses =
        function?.collectDescendantsOfType<KtNameReferenceExpression> {
          it.getReferencedName() == reference.getReferencedName()
        }
    return uses == null || uses.size > 1
  }

  private companion object {
    const val DEFAULT_ITERATIONS = 600_000
    const val DEFAULT_BCRYPT_COST = 10
  }
}
