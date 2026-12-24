package nl.makan1869.securityscanner.spring.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.isUnqualified
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports Spring's MD5 helpers in `org.springframework.util.DigestUtils`: `md5Digest`,
 * `md5DigestAsHex` and `appendMd5DigestAsHex`. MD5 is a broken hash; use SHA-256 or stronger for
 * integrity, and BCrypt/Argon2 for passwords. These names do not exist in commons-codec, whose
 * `DigestUtils` is covered by the core rule of the same name.
 *
 * Noncompliant:
 * ```kotlin
 * val etag = DigestUtils.md5DigestAsHex(bytes)
 * val digest = DigestUtils.md5Digest(bytes)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val etag = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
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
    val name = expression.calleeName ?: return
    val isSpringDigest =
        name in SPRING_DIGEST_UTILS &&
            (expression.isStaticCall("DigestUtils", name) || expression.isUnqualified)
    if (isSpringDigest) {
      report(
          expression,
          "DigestUtils.$name uses MD5, a broken hash; use SHA-256 or stronger " +
              "(and BCrypt/Argon2 for passwords).",
      )
    }
  }

  private companion object {
    val SPRING_DIGEST_UTILS = setOf("md5Digest", "md5DigestAsHex", "appendMd5DigestAsHex")
  }
}
