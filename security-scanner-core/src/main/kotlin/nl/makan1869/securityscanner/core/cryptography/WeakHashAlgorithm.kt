package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.firstStringArgument
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.isUnqualified
import nl.makan1869.securityscanner.psi.staticReceiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports broken or weak hash algorithms: MD2, MD5 and SHA-1, via `MessageDigest.getInstance`,
 * Spring's and commons-codec's `DigestUtils`, Guava's `Hashing` and `Mac.getInstance("HmacMD5")`.
 * Use SHA-256 or stronger for integrity, and BCrypt/Argon2 for passwords.
 *
 * Noncompliant:
 * ```kotlin
 * val digest = MessageDigest.getInstance("MD5")
 * val etag = DigestUtils.md5DigestAsHex(bytes)
 * val hash = Hashing.sha1().hashBytes(bytes)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val digest = MessageDigest.getInstance("SHA-256")
 * val hash = Hashing.sha256().hashBytes(bytes)
 * ```
 */
class WeakHashAlgorithm(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Weak hash algorithms (MD2, MD5, SHA-1) must not be used.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val algorithm = weakAlgorithm(expression) ?: return
    report(
        expression,
        "$algorithm is a broken or weak hash; use SHA-256 or stronger " +
            "(and BCrypt/Argon2 for passwords).",
    )
  }

  private fun weakAlgorithm(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    val receiver = call.staticReceiverName
    return when {
      call.isStaticCall("MessageDigest", "getInstance") ->
          call.firstStringArgument()?.takeIf { it.uppercase() in WEAK_DIGESTS }
      call.isStaticCall("Mac", "getInstance") ->
          call.firstStringArgument()?.takeIf { it.equals("HmacMD5", ignoreCase = true) }
      receiver == "DigestUtils" && name in DIGEST_UTILS -> "DigestUtils.$name"
      call.isUnqualified && name in DISTINCTIVE_DIGEST_UTILS -> name
      call.isStaticCall("Hashing", "md5", "sha1") -> "Hashing.$name"
      else -> null
    }
  }

  private companion object {
    val WEAK_DIGESTS = setOf("MD2", "MD5", "SHA-1", "SHA1", "SHA")

    val DIGEST_UTILS =
        setOf(
            "md5Digest",
            "md5DigestAsHex",
            "appendMd5DigestAsHex",
            "md2",
            "md2Hex",
            "md5",
            "md5Hex",
            "sha",
            "shaHex",
            "sha1",
            "sha1Hex",
            "getMd5Digest",
            "getSha1Digest",
            "getShaDigest",
        )

    /** Names unlikely to clash with unrelated functions when called without a receiver. */
    val DISTINCTIVE_DIGEST_UTILS =
        setOf("md5Digest", "md5DigestAsHex", "appendMd5DigestAsHex", "md5Hex", "sha1Hex")
  }
}
