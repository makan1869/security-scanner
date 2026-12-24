package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.firstStringArgument
import nl.makan1869.securityscanner.psi.isLiteralBytes
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.isUnqualified
import nl.makan1869.securityscanner.psi.staticReceiverName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports weak ciphers and cipher misuse: DES, Triple DES, RC2, RC4 and Blowfish, ECB mode, plain
 * `"AES"` (which defaults to AES/ECB), Spring Security Crypto's `Encryptors.noOpText()` and
 * deterministic `Encryptors.queryableText()`, and static initialization vectors.
 *
 * Noncompliant:
 * ```kotlin
 * val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
 * val aes = Cipher.getInstance("AES")
 * val encryptor = Encryptors.queryableText(password, salt)
 * val iv = IvParameterSpec(ByteArray(16))
 * ```
 *
 * Compliant:
 * ```kotlin
 * val cipher = Cipher.getInstance("AES/GCM/NoPadding")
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
    val problem = problemOf(expression) ?: return
    report(expression, problem)
  }

  private fun problemOf(call: KtCallExpression): String? =
      when {
        call.isStaticCall("Cipher", GET_INSTANCE) ->
            call.firstStringArgument()?.let(::weakTransformation)?.let {
              "Cipher uses $it; choose an authenticated mode such as AES/GCM/NoPadding."
            }
        call.isStaticCall("KeyGenerator", GET_INSTANCE) ||
            call.isStaticCall("SecretKeyFactory", GET_INSTANCE) ->
            call.firstStringArgument()?.takeIf(::isWeakAlgorithm)?.let {
              "$it is a weak algorithm; use AES-256 (or PBKDF2/Argon2 for key derivation)."
            }
        call.calleeName == "IvParameterSpec" -> staticIvProblem(call.argument(0))
        call.calleeName == "GCMParameterSpec" -> staticIvProblem(call.argument(1))
        call.staticReceiverName == "Encryptors" || call.isUnqualified -> encryptorProblem(call)
        else -> null
      }

  private fun encryptorProblem(call: KtCallExpression): String? =
      when {
        call.calleeName == "noOpText" -> "Encryptors.noOpText() does not encrypt anything."
        call.calleeName == "queryableText" ->
            "Encryptors.queryableText() is deterministic and leaks equal plaintexts; " +
                "use Encryptors.delux() or Encryptors.stronger()."
        else -> null
      }

  private fun staticIvProblem(iv: KtExpression?): String? =
      "The IV is a constant; generate a fresh random IV with SecureRandom per encryption."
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
      parts.getOrNull(1) == "ECB" && algorithm != "RSA" -> "ECB mode"
      else -> null
    }
  }

  private fun isWeakAlgorithm(name: String): Boolean =
      name.uppercase().let { it in WEAK_ALGORITHMS || it.startsWith("PBEWITHMD5") }

  private companion object {
    const val GET_INSTANCE = "getInstance"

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
