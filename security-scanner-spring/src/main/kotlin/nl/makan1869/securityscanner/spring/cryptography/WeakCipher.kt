package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isUnqualified
import nl.makan1869.securityscanner.psi.staticReceiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports weak Spring Security Crypto text encryptors: `Encryptors.noOpText()`, which does not
 * encrypt at all, and the deterministic `Encryptors.queryableText()`, which leaks equal plaintexts.
 * Plain JVM cipher misuse is covered by the core rule of the same name.
 *
 * Noncompliant:
 * ```kotlin
 * val plain = Encryptors.noOpText()
 * val encryptor = Encryptors.queryableText(password, salt)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val encryptor = Encryptors.delux(password, salt)
 * ```
 */
class WeakCipher(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Weak ciphers, ECB mode and static IVs must not be used.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.staticReceiverName != "Encryptors" && !expression.isUnqualified) return
    when (expression.calleeName) {
      "noOpText" -> report(expression, "Encryptors.noOpText() does not encrypt anything.")
      "queryableText" ->
          report(
              expression,
              "Encryptors.queryableText() is deterministic and leaks equal plaintexts; " +
                  "use Encryptors.delux() or Encryptors.stronger().",
          )
    }
  }
}
