package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

// Helpers shared by the TLS, key size, key derivation and gRPC rules (PSI only).

private val SCOPE_FUNCTIONS = setOf("apply", "also", "let", "run")

/**
 * Splits a qualified expression into its parts, from the root to the last selector: `a.b().c()`
 * gives `a`, `b()` and `c()`. Any other expression gives a list with only itself.
 */
@InternalSecurityScannerApi
fun KtExpression.callChainParts(): List<KtExpression> {
  val expression = unwrapParentheses()
  return if (expression is KtQualifiedExpression) {
    expression.receiverExpression.callChainParts() + listOfNotNull(expression.selectorExpression)
  } else {
    listOf(expression)
  }
}

/**
 * The parts of the receiver chain of this call, from the root. Follow one local `val` and the
 * receiver of an enclosing `apply`, `also`, `let` or `run` block. The list is empty when there is
 * no receiver.
 */
@InternalSecurityScannerApi
fun KtCallExpression.receiverParts(): List<KtExpression> {
  val scopeCall = enclosingLambdaCall?.takeIf { it.calleeName in SCOPE_FUNCTIONS }
  val receiver = receiverExpression?.unwrapParentheses()
  val isImplicit =
      receiver == null ||
          receiver is KtNameReferenceExpression && receiver.getReferencedName() == "it"
  if (isImplicit) return scopeCall?.receiverParts().orEmpty()
  val parts = receiver.callChainParts()
  val single = parts.singleOrNull() as? KtNameReferenceExpression
  val resolved = single?.resolveLocalValue()
  return if (resolved == null || resolved is KtNameReferenceExpression) {
    parts
  } else {
    resolved.callChainParts()
  }
}

/**
 * The call `[receiver].[names]` in these chain parts, or `null`. The call must directly follow a
 * name that equals [receiver].
 */
@InternalSecurityScannerApi
fun List<KtExpression>.findStaticCall(receiver: String, vararg names: String): KtCallExpression? =
    withIndex()
        .firstOrNull { (index, part) ->
          part is KtCallExpression &&
              part.calleeName in names &&
              (getOrNull(index - 1) as? KtNameReferenceExpression)?.getReferencedName() == receiver
        }
        ?.value as? KtCallExpression

/** The value of an integer literal such as `2048` or `1_024`, or `null`. */
@InternalSecurityScannerApi
fun KtExpression.literalIntValue(): Int? =
    (unwrapParentheses() as? KtConstantExpression)?.text?.replace("_", "")?.toIntOrNull()

/** `true` for the literal `null`. */
@InternalSecurityScannerApi
fun KtExpression.isNullLiteral(): Boolean =
    unwrapParentheses().let { it is KtConstantExpression && it.text == "null" }

/** All constant strings in this element, including the element itself. */
@InternalSecurityScannerApi
fun PsiElement.constantStrings(): List<String> =
    (listOf(this) + collectDescendantsOfType<KtStringTemplateExpression>())
        .filterIsInstance<KtStringTemplateExpression>()
        .mapNotNull { it.constantStringValue() }

/** The names of all name references in this element, including the element itself. */
@InternalSecurityScannerApi
fun PsiElement.referencedNames(): List<String> =
    (listOf(this) + collectDescendantsOfType<KtNameReferenceExpression>())
        .filterIsInstance<KtNameReferenceExpression>()
        .map { it.getReferencedName() }

/** All constant strings in the arguments of this call. */
@InternalSecurityScannerApi
fun KtCallExpression.argumentStrings(): List<String> = argumentExpressions.flatMap {
  it.constantStrings()
}

/** The name that an assignment writes to: `x` for `x = 1` and `a.x = 1`. `null` otherwise. */
@InternalSecurityScannerApi
val KtBinaryExpression.assignedName: String?
  get() {
    if (operationToken != KtTokens.EQ) return null
    return when (val target = left?.unwrapParentheses()) {
      is KtNameReferenceExpression -> target.getReferencedName()
      is KtQualifiedExpression -> target.selectorName
      else -> null
    }
  }
