package nl.makan1869.securityscanner.core.cryptography

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverParts
import nl.makan1869.securityscanner.psi.staticReceiverName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty

/**
 * Reports predictable random number generators in a function, property or variable with a
 * security-related name. The generators are `java.util.Random`, `Math.random()`,
 * `kotlin.random.Random`, `ThreadLocalRandom` and commons-lang `RandomStringUtils.random*`. The
 * option `securitySensitiveNamePattern` sets the names. Use `SecureRandom` instead.
 *
 * The rule also reports a constant seed for a `SecureRandom`: `SecureRandom(byteArrayOf(..))`, and
 * `setSeed` with a literal, `System.currentTimeMillis()` or `System.nanoTime()`. These findings do
 * not depend on a name. The rule reports a `Random` with a literal seed in a security-sensitive
 * context.
 *
 * Noncompliant:
 * ```kotlin
 * fun generateResetToken(): String = Random.nextLong().toString(16)
 * val sessionId = Math.random().toString()
 * fun newPassword() = RandomStringUtils.randomAlphanumeric(12)
 * val random = SecureRandom().apply { setSeed(42L) }
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun generateResetToken(): String = SecureRandom().nextLong().toString(16)
 * fun pickColor(): Int = Random.nextInt(5)
 * ```
 */
class InsecureRandomForSecurity(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Use SecureRandom, not predictable generators, for security-sensitive values.",
    ) {

  @Configuration("Names of functions, properties and variables that are security-sensitive.")
  private val securitySensitiveNamePattern: Regex by config(DEFAULT_SENSITIVE_NAMES) { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    constantSeedProblem(expression)?.let {
      report(expression, it)
      return
    }
    val source = insecureSource(expression)
    if (source != null && isInSensitiveContext(expression)) {
      report(expression, "$source is predictable. Use SecureRandom for security-sensitive values.")
    }
  }

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val receiver = expression.receiverExpression as? KtNameReferenceExpression
    val selector = expression.selectorExpression as? KtNameReferenceExpression
    if (
        receiver?.getReferencedName() == RANDOM &&
            selector?.getReferencedName() == "Default" &&
            isInSensitiveContext(expression)
    ) {
      report(
          expression,
          "Random.Default is predictable. Use SecureRandom for security-sensitive values.",
      )
    }
  }

  private fun constantSeedProblem(call: KtCallExpression): String? =
      when {
        call.calleeName == SECURE_RANDOM && call.argument(0)?.isLiteralBytes() == true ->
            "This SecureRandom has a constant seed. Use the default seed."
        call.calleeName == "setSeed" && isSecureRandomReceiver(call) && isConstantSeed(call) ->
            "A constant or time-based seed makes SecureRandom predictable. Do not call setSeed."
        else -> null
      }

  private fun isSecureRandomReceiver(call: KtCallExpression): Boolean {
    val parts = call.receiverParts()
    return parts.any {
      (it as? KtCallExpression)?.calleeName == SECURE_RANDOM ||
          (it as? KtNameReferenceExpression)?.getReferencedName() in SECURE_RANDOM_NAMES
    }
  }

  private fun isConstantSeed(call: KtCallExpression): Boolean {
    val seed: KtExpression = call.argument(0)?.unwrapParentheses() ?: return false
    val timeCall = (seed as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression
    return seed is KtConstantExpression ||
        seed.isLiteralBytes() ||
        timeCall != null && seed.text.startsWith("System.") && timeCall.calleeName in TIME_FUNCTIONS
  }

  private fun insecureSource(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    return when {
      name == RANDOM -> RANDOM
      call.isStaticCall("Math", "random") -> "Math.random()"
      call.isStaticCall(RANDOM, name) && name.startsWith("next") -> "Random.$name()"
      call.isStaticCall("ThreadLocalRandom", "current") -> "ThreadLocalRandom"
      call.staticReceiverName == "RandomStringUtils" && name.startsWith("random") ->
          "RandomStringUtils.$name()"
      else -> null
    }
  }

  private fun isInSensitiveContext(element: PsiElement): Boolean =
      generateSequence(element.parent) { it.parent }
          .mapNotNull {
            when (it) {
              is KtNamedFunction -> it.name
              is KtProperty -> it.name
              is KtParameter -> it.name
              else -> null
            }
          }
          .any { securitySensitiveNamePattern.matches(it) }

  private companion object {
    const val RANDOM = "Random"
    const val SECURE_RANDOM = "SecureRandom"

    val SECURE_RANDOM_NAMES = setOf(SECURE_RANDOM, "secureRandom", "secRandom")
    val TIME_FUNCTIONS = setOf("currentTimeMillis", "nanoTime")

    const val DEFAULT_SENSITIVE_NAMES =
        "(?i).*(token|password|secret|nonce|salt|otp|key|session|csrf|reset|activation|" +
            "verification|invite|apikey|jti).*"
  }
}
