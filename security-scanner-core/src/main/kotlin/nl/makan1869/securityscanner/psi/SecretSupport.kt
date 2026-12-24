package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtPrefixExpression
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers shared by the secret, token, session and cookie rules.

/** The named function that contains this element, or `null` for a property initializer. */
@InternalSecurityScannerApi
val KtElement.enclosingFunction: KtNamedFunction?
  get() = getParentOfType<KtNamedFunction>(strict = true)

/** `true` if the file imports something from one of the packages or classes [prefixes]. */
@InternalSecurityScannerApi
fun KtFile.importsFrom(vararg prefixes: String): Boolean = importDirectives.any { directive ->
  val path = directive.importPath?.pathStr
  path != null && prefixes.any { path.startsWith(it) }
}

/**
 * The value of an integer expression made of literals, `-`, `+` and `*` (for example `60 * 60 *
 * 24`), or `null` when the expression is anything else.
 */
@InternalSecurityScannerApi
fun KtExpression.constantLongValue(): Long? =
    when (val expression = unwrapParentheses()) {
      is KtConstantExpression -> expression.text.replace("_", "").trimEnd('L', 'l').toLongOrNull()
      is KtPrefixExpression ->
          if (expression.operationToken == KtTokens.MINUS) {
            expression.baseExpression?.constantLongValue()?.let { -it }
          } else {
            null
          }
      is KtBinaryExpression -> binaryLongValue(expression)
      else -> null
    }

private fun binaryLongValue(expression: KtBinaryExpression): Long? {
  val left = expression.left?.constantLongValue()
  val right = expression.right?.constantLongValue()
  return when {
    left == null || right == null -> null
    expression.operationToken == KtTokens.MUL -> left * right
    expression.operationToken == KtTokens.PLUS -> left + right
    else -> null
  }
}

/** `true` for `"literal".toCharArray()` where the literal is a plausible secret (not blank). */
@InternalSecurityScannerApi
fun KtExpression.isLiteralChars(): Boolean {
  val expression = unwrapParentheses() as? KtDotQualifiedExpression ?: return false
  return expression.selectorName == "toCharArray" && expression.receiverExpression.isSecretLiteral()
}
