package nl.makan1869.securityscanner.spring.accesscontrol

import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.getQualifiedExpressionForSelector

// Helpers of the OpenRedirect rule.

private val REDIRECT_PREFIXES = listOf("redirect:", "forward:")
private val DISPATCH_CALLS = setOf("forward", "include")

/** `true` if the text starts with the `redirect:` or `forward:` view prefix. */
internal fun String.startsWithPrefix(): Boolean = REDIRECT_PREFIXES.any { startsWith(it) }

/**
 * `true` if the code uses the dispatcher with `forward` or `include`, directly or through a `val`.
 */
internal fun KtCallExpression.isDispatched(): Boolean {
  val self: KtExpression = getQualifiedExpressionForSelector() ?: this
  val outer = self.parent as? KtQualifiedExpression
  val variable = (self.parent as? KtProperty)?.name
  return if (outer?.receiverExpression === self) {
    (outer.selectorExpression as? KtCallExpression)?.calleeName in DISPATCH_CALLS
  } else {
    variable != null &&
        getParentOfType<KtNamedFunction>(strict = true)
            ?.collectDescendantsOfType<KtCallExpression>()
            ?.any { it.calleeName in DISPATCH_CALLS && it.receiverExpression?.text == variable } ==
            true
  }
}

/** `true` if the expression is the header name `Location`. */
internal fun KtExpression.isLocationHeader(): Boolean {
  val expression = unwrapParentheses()
  val name =
      (expression as? KtNameReferenceExpression)?.getReferencedName()
          ?: (expression as? KtDotQualifiedExpression)?.selectorName
          ?: (expression as? KtStringTemplateExpression)?.entries?.joinToString("") { it.text }
  return name.equals("Location", ignoreCase = true)
}
