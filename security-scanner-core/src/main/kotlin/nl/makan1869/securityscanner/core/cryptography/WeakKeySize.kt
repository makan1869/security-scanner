package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findStaticCall
import nl.makan1869.securityscanner.psi.firstStringArgument
import nl.makan1869.securityscanner.psi.literalIntValue
import nl.makan1869.securityscanner.psi.receiverParts
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports key sizes that are too small. The rule checks `KeyPairGenerator.initialize(n)` for RSA,
 * DSA and DH, and for EC. It checks `KeyGenerator.init(n)` for AES. It also checks
 * `RSAKeyGenParameterSpec(n, ..)` and `ECGenParameterSpec` with a weak curve such as `secp192r1`.
 * The key size must be a literal. The minimum sizes are options.
 *
 * See the OWASP Cryptographic Storage Cheat Sheet. Use RSA with at least 2048 bits. Use EC with at
 * least 224 bits. Use AES with at least 128 bits.
 *
 * Noncompliant:
 * ```kotlin
 * val generator = KeyPairGenerator.getInstance("RSA")
 * generator.initialize(1024)
 * val spec = ECGenParameterSpec("secp192r1")
 * ```
 *
 * Compliant:
 * ```kotlin
 * val generator = KeyPairGenerator.getInstance("RSA")
 * generator.initialize(3072)
 * val spec = ECGenParameterSpec("secp256r1")
 * ```
 */
class WeakKeySize(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Do not use cryptographic keys that are too small.") {

  @Configuration("Minimum key size in bits for RSA, DSA and DH.")
  private val minimumRsaBits: Int by config(DEFAULT_RSA_BITS)

  @Configuration("Minimum key size in bits for EC keys.")
  private val minimumEcBits: Int by config(DEFAULT_EC_BITS)

  @Configuration("Minimum key size in bits for AES keys.")
  private val minimumAesBits: Int by config(DEFAULT_AES_BITS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    when (expression.calleeName) {
      "initialize" -> checkInitialize(expression)
      "init" -> checkAesInit(expression)
      "RSAKeyGenParameterSpec" ->
          checkBits(expression, expression.argument(0), minimumRsaBits, "RSA")
      "ECGenParameterSpec" -> checkCurve(expression)
    }
  }

  private fun checkInitialize(call: KtCallExpression) {
    val generator = call.receiverParts().findStaticCall("KeyPairGenerator", "getInstance")
    val algorithm = generator?.firstStringArgument()?.uppercase()
    val minimum =
        when (algorithm) {
          in FINITE_FIELD_ALGORITHMS -> minimumRsaBits
          "EC" -> minimumEcBits
          else -> null
        }
    if (algorithm != null && minimum != null) {
      checkBits(call, call.argument(0), minimum, algorithm)
    }
  }

  private fun checkAesInit(call: KtCallExpression) {
    val generator = call.receiverParts().findStaticCall("KeyGenerator", "getInstance") ?: return
    if (generator.firstStringArgument()?.uppercase() == "AES") {
      checkBits(call, call.argument(0), minimumAesBits, "AES")
    }
  }

  private fun checkBits(
      call: KtCallExpression,
      size: org.jetbrains.kotlin.psi.KtExpression?,
      minimum: Int,
      algorithm: String,
  ) {
    val bits = size?.literalIntValue() ?: return
    if (bits < minimum) {
      report(call, "A $algorithm key of $bits bits is too small. Use at least $minimum bits.")
    }
  }

  private fun checkCurve(call: KtCallExpression) {
    val curve = call.argument(0)?.constantStringValue() ?: return
    val bits = CURVE_BITS.find(curve)?.groupValues?.get(1)?.toIntOrNull() ?: return
    if (bits < minimumEcBits) {
      report(call, "The curve $curve is too small. Use a curve of at least $minimumEcBits bits.")
    }
  }

  private companion object {
    const val DEFAULT_RSA_BITS = 2048
    const val DEFAULT_EC_BITS = 224
    const val DEFAULT_AES_BITS = 128

    val FINITE_FIELD_ALGORITHMS = setOf("RSA", "DSA", "DH", "DIFFIEHELLMAN")

    val CURVE_BITS =
        Regex("""^(?:secp|prime|sect|brainpoolP|c2tnb)(\d+)""", RegexOption.IGNORE_CASE)
  }
}
