package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isUnqualified
import nl.makan1869.securityscanner.psi.staticReceiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports weak text encryptors of Spring Security Crypto: `Encryptors.noOpText()`, which does not
 * encrypt at all, and the deterministic `Encryptors.queryableText()`, which leaks equal plaintexts.
 * The core rule of the same name covers plain JVM cipher misuse.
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
        "Do not use weak ciphers, ECB mode or static IVs.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.staticReceiverName != "Encryptors" && !expression.isUnqualified) return
    when (expression.calleeName) {
      "noOpText" -> report(expression, "Encryptors.noOpText() does not encrypt anything.")
      "queryableText" ->
          report(
              expression,
              "Encryptors.queryableText() is deterministic and leaks equal plaintexts. " +
                  "Use Encryptors.delux() or Encryptors.stronger().",
          )
    }
  }
}
