package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.firstStringArgument
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports weak ciphers and cipher misuse. The rule reports DES, Triple DES, RC2, RC4 and Blowfish,
 * ECB mode, plain `"AES"` (which defaults to AES/ECB), and static initialization vectors. The rule
 * also reports RSA without OAEP padding. Plain `"RSA"` uses PKCS#1 v1.5, and `PKCS1Padding` and
 * `NoPadding` are not safe for encryption. The rule does not report `Signature` algorithms such as
 * `SHA256withRSA`. See the OWASP Cryptographic Storage Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
 * val aes = Cipher.getInstance("AES")
 * val iv = IvParameterSpec(ByteArray(16))
 * val rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding")
 * ```
 *
 * Compliant:
 * ```kotlin
 * val cipher = Cipher.getInstance("AES/GCM/NoPadding")
 * val rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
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
    val problem = problemOf(expression) ?: return
    report(expression, problem)
  }

  private fun problemOf(call: KtCallExpression): String? =
      when {
        call.isStaticCall("Cipher", GET_INSTANCE) ->
            call.firstStringArgument()?.let(::weakTransformation)?.let {
              if (it.startsWith("RSA")) {
                "Cipher uses $it. Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding."
              } else {
                "Cipher uses $it. Choose an authenticated mode such as AES/GCM/NoPadding."
              }
            }
        call.isStaticCall("KeyGenerator", GET_INSTANCE) ||
            call.isStaticCall("SecretKeyFactory", GET_INSTANCE) ->
            call.firstStringArgument()?.takeIf(::isWeakAlgorithm)?.let {
              "$it is a weak algorithm. Use AES-256 (or PBKDF2/Argon2 for key derivation)."
            }
        call.calleeName == "IvParameterSpec" -> staticIvProblem(call.argument(0))
        call.calleeName == "GCMParameterSpec" -> staticIvProblem(call.argument(1))
        else -> null
      }

  private fun staticIvProblem(iv: KtExpression?): String? =
      "The IV is a constant. Generate a fresh random IV with SecureRandom per encryption."
          .takeIf { iv != null && isStaticIv(iv) }

  private fun isStaticIv(iv: KtExpression): Boolean {
    val expression = iv.unwrapParentheses()
    val isZeroedArray =
        expression is KtCallExpression &&
            expression.calleeName == "ByteArray" &&
            expression.valueArguments.size == 1 &&
            expression.lambdaArguments.isEmpty()
    return isZeroedArray || iv.isLiteralBytes()
  }

  private fun weakTransformation(transformation: String): String? {
    val parts = transformation.uppercase().split('/')
    val algorithm = parts.first()
    return when {
      isWeakAlgorithm(algorithm) -> algorithm
      algorithm == "AES" && parts.size == 1 -> "AES without an explicit mode (defaults to ECB)"
      algorithm == "RSA" && parts.size == 1 -> "RSA without OAEP (defaults to PKCS#1 v1.5 padding)"
      algorithm == "RSA" && parts.getOrNull(2) in RSA_WEAK_PADDINGS ->
          "RSA with ${parts[2]} instead of OAEP"
      parts.getOrNull(1) == "ECB" && algorithm != "RSA" -> "ECB mode"
      else -> null
    }
  }

  private fun isWeakAlgorithm(name: String): Boolean =
      name.uppercase().let { it in WEAK_ALGORITHMS || it.startsWith("PBEWITHMD5") }

  private companion object {
    const val GET_INSTANCE = "getInstance"

    val RSA_WEAK_PADDINGS = setOf("PKCS1PADDING", "NOPADDING")

    val WEAK_ALGORITHMS =
        setOf(
            "DES",
            "DESEDE",
            "DESEDEWRAP",
            "TRIPLEDES",
            "RC2",
            "RC4",
            "ARCFOUR",
            "BLOWFISH",
        )
  }
}
