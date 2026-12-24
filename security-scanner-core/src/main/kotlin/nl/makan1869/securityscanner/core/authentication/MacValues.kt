package nl.makan1869.securityscanner.core.authentication

import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.chainNames
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFunction
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

private val MAC_NAME = Regex("(?i).*(signature|hmac|digest|mac)$")
private val EXPECTED_NAME = Regex("(?i)expected(Sig|Signature|Mac|Hmac).*")
private val DIGEST_RECEIVER = Regex("(?i).*(messagedigest|digest|md\\d*|hasher)")
private val MAC_RECEIVER = Regex("(?i).*mac")
private val HMAC_CALLS = Regex("hmac(Sha1|Sha256|Sha384|Sha512|Md5)(Hex)?|HmacUtils|hmac(Hex)?")
private val SIZE_SELECTORS = setOf("size", "length", "hashCode", "count", "lastIndex", "indices")

/** The MAC and digest values that one function computes. */
internal class MacValues(function: KtFunction) {
  private val derivedNames: Set<String>
  private val computesMac: Boolean =
      function.collectDescendantsOfType<KtCallExpression>().any { it.isMacCall() }

  init {
    val properties = function.collectDescendantsOfType<KtProperty>().filter { it.name != null }
    val derived = mutableSetOf<String>()
    derivedNames = derived
    var size = -1
    while (size != derived.size) {
      size = derived.size
      properties
          .filter { property -> property.initializer?.let(::containsMac) == true }
          .mapNotNullTo(derived) { it.name }
    }
  }

  /** `true` if the expression is a MAC or digest, or has a name that suggests one. */
  fun isMacValue(expression: KtExpression): Boolean {
    val unwrapped = expression.unwrapParentheses()
    val name = nameOf(unwrapped)
    return if (name != null) {
      name in derivedNames ||
          computesMac && (MAC_NAME.matches(name) || EXPECTED_NAME.matches(name)) ||
          unwrapped is KtDotQualifiedExpression &&
              name !in SIZE_SELECTORS &&
              containsMac(unwrapped.receiverExpression)
    } else {
      unwrapped.selectorName !in SIZE_SELECTORS && containsMac(unwrapped)
    }
  }

  private fun nameOf(expression: KtExpression): String? =
      when (expression) {
        is KtNameReferenceExpression -> expression.getReferencedName()
        is KtDotQualifiedExpression ->
            (expression.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
        else -> null
      }

  private fun containsMac(expression: KtExpression): Boolean {
    val calls =
        expression.collectDescendantsOfType<KtCallExpression>() +
            listOfNotNull(expression as? KtCallExpression)
    val references =
        expression.collectDescendantsOfType<KtNameReferenceExpression>() +
            listOfNotNull(expression as? KtNameReferenceExpression)
    return calls.any { it.isMacCall() } || references.any { it.getReferencedName() in derivedNames }
  }
}

private fun KtCallExpression.isMacCall(): Boolean {
  val name = calleeName ?: return false
  val chain = chainNames
  return when {
    name == "doFinal" -> chain.any { MAC_RECEIVER.matches(it) }
    name == "digest" -> chain.any { DIGEST_RECEIVER.matches(it) }
    else -> HMAC_CALLS.matches(name)
  }
}
