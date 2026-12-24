package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.enclosingFunction
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports comparisons of a MAC or digest value with `==`, `!=`, `equals`, `contentEquals` or
 * `Arrays.equals`. These comparisons stop at the first different byte. An attacker can measure the
 * time and learn the correct value byte by byte.
 *
 * The rule reports a comparison when the same function computes one operand from a MAC or digest.
 * Examples are `Mac.doFinal`, `MessageDigest.digest`, `HmacUtils`, `Hashing.hmacSha256`, or an
 * encoding of these through a local `val`. The rule also reports an operand with a name such as
 * `signature`, `hmac`, `digest` or `expectedSig` when the function computes a MAC or digest. The
 * rule does not report comparisons of passwords and tokens when the function has no MAC. Read the
 * OWASP Cryptographic Storage Cheat Sheet. Use `MessageDigest.isEqual`.
 *
 * Noncompliant:
 * ```kotlin
 * fun check(mac: Mac, body: ByteArray, header: String): Boolean {
 *   val expected = Hex.encodeHexString(mac.doFinal(body))
 *   return expected == header
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun check(mac: Mac, body: ByteArray, header: ByteArray): Boolean =
 *     MessageDigest.isEqual(mac.doFinal(body), header)
 * ```
 */
class NonConstantTimeComparison(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Compare MAC and digest values in constant time.",
    ) {

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (
        expression.operationToken != KtTokens.EQEQ && expression.operationToken != KtTokens.EXCLEQ
    ) {
      return
    }
    check(expression, expression.left, expression.right)
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val argument = expression.valueArguments.firstOrNull()?.getArgumentExpression()
    val qualified = expression.parent as? KtDotQualifiedExpression
    if (name != "equals" && name != "contentEquals") return
    if (expression.receiverName == "Arrays") {
      check(expression, argument, expression.valueArguments.getOrNull(1)?.getArgumentExpression())
    } else if (qualified?.selectorExpression == expression) {
      check(expression, qualified.receiverExpression, argument)
    }
  }

  private fun check(reported: KtElement, first: KtExpression?, second: KtExpression?) {
    val function = reported.enclosingFunction
    if (first == null || second == null || function == null) return
    val values = MacValues(function)
    val operands = listOf(first, second)
    if (operands.none { it.isTrivial() } && operands.any { values.isMacValue(it) }) {
      report(
          reported,
          "The code compares a MAC or digest in variable time. " +
              "Use MessageDigest.isEqual(..) to compare it in constant time.",
      )
    }
  }

  private fun KtExpression.isTrivial(): Boolean {
    val expression = unwrapParentheses()
    return expression is KtConstantExpression ||
        expression.constantStringValue() != null ||
        expression.text == "null"
  }

  private companion object {
    val EQUALITY_OPERATORS = setOf(KtTokens.EQEQ, KtTokens.EXCLEQ)
  }
}
