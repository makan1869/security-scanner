package nl.makan1869.securityscanner.spring.injection

import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression

private val BYTE_CONVERSIONS = setOf("toByteArray", "encodeToByteArray")

/**
 * `true` if this argument is a string built from non-constant parts, or one that refers to a
 * parameter of a Spring request handler. The function follows one local `val`.
 */
internal fun KtExpression.isDynamicOrUserInput(): Boolean {
  val value = resolveLocalValue().withoutByteConversion()
  return value.dynamicStringParts() != null || value.referencesAny(userInputParameterNames())
}

// `x` for `x.toByteArray()`. Otherwise, the expression itself.
private fun KtExpression.withoutByteConversion(): KtExpression {
  if (this is KtDotQualifiedExpression && selectorName in BYTE_CONVERSIONS) {
    val selector = selectorExpression
    if (selector is KtCallExpression && selector.valueArguments.isEmpty()) {
      return receiverExpression.resolveLocalValue()
    }
  }
  return this
}
