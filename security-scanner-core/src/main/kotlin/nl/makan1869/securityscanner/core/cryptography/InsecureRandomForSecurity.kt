package nl.makan1869.securityscanner.core.cryptography

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.staticReceiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty

/**
 * Reports predictable random number generators (`java.util.Random`, `Math.random()`,
 * `kotlin.random.Random`, `ThreadLocalRandom`, commons-lang `RandomStringUtils.random*`) used
 * inside a function, property or variable whose name suggests a security purpose, see
 * `securitySensitiveNamePattern`. Use `SecureRandom` instead.
 *
 * Noncompliant:
 * ```kotlin
 * fun generateResetToken(): String = Random.nextLong().toString(16)
 * val sessionId = Math.random().toString()
 * fun newPassword() = RandomStringUtils.randomAlphanumeric(12)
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
        "Security-sensitive values must use SecureRandom, not predictable generators.",
    ) {

  @Configuration("Names of functions, properties and variables that are security-sensitive.")
  private val securitySensitiveNamePattern: Regex by config(DEFAULT_SENSITIVE_NAMES) { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val source = insecureSource(expression)
    if (source != null && isInSensitiveContext(expression)) {
      report(expression, "$source is predictable; use SecureRandom for security-sensitive values.")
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
          "Random.Default is predictable; use SecureRandom for security-sensitive values.",
      )
    }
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

    const val DEFAULT_SENSITIVE_NAMES =
        "(?i).*(token|password|secret|nonce|salt|otp|key|session|csrf|resetcode|" +
            "verificationcode).*"
  }
}
