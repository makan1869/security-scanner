package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers for regular expression injection rules (ReDoS). The rules in the Spring and Quarkus
// rule sets share them. They only find where the code creates a pattern from an expression.

private const val PATTERN_CLASS = "Pattern"
private val ESCAPE_CALLS = setOf("escape", "quote", "escapeReplacement")
private val ESCAPE_RECEIVERS = setOf("Regex", PATTERN_CLASS, "Matcher")
private val REGEX_NAME = Regex("(?i).*(regex|pattern|matcher|^re$).*")

/**
 * The expression that the call compiles as a regular expression, when the call creates one:
 * `Regex(x)`, `x.toRegex()`, `Pattern.compile(x)`, `Pattern.matches(x, input)` or
 * `input.matches(x)` on a `String`. Gives `null` for all other calls, and when the call asks for
 * literal matching (`RegexOption.LITERAL`, `Pattern.LITERAL`).
 */
@InternalSecurityScannerApi
fun KtCallExpression.regexPatternExpression(): KtExpression? {
  if (valueArguments.drop(1).any { it.text.contains("LITERAL") }) return null
  return when {
    calleeName == "Regex" && receiverExpression == null -> argument(0)
    calleeName == "toRegex" -> receiverExpression
    calleeName == "compile" && receiverName == PATTERN_CLASS -> argument(0)
    calleeName == "matches" && receiverName == PATTERN_CLASS -> argument(0)
    calleeName == "matches" && receiverIsString() -> argument(0)
    else -> null
  }
}

// `subject.matches(pattern)` is a regex sink only when the receiver is a String. For a Regex
// receiver, the argument is the subject.
private fun KtCallExpression.receiverIsString(): Boolean {
  val receiver = receiverExpression?.unwrapParentheses() ?: return false
  return when {
    receiver is KtStringTemplateExpression -> true
    receiver is KtNameReferenceExpression ->
        !REGEX_NAME.matches(receiver.getReferencedName()) && receiver.isDeclaredAsString()
    else -> false
  }
}

private fun KtNameReferenceExpression.isDeclaredAsString(): Boolean {
  val name = getReferencedName()
  val scope = getParentOfType<KtNamedFunction>(strict = true) ?: return false
  val parameters = scope.valueParameters.filter { it.name == name }
  val locals = scope.collectDescendantsOfType<KtProperty> { it.name == name }
  return parameters.any { it.isStringTyped() } ||
      locals.any { it.initializer is KtStringTemplateExpression }
}

private fun KtParameter.isStringTyped(): Boolean =
    typeReference?.text?.trimEnd('?') in setOf("String", "CharSequence")

/**
 * `true` if this regular expression pattern comes from user input without escaping. [isTainted]
 * tells whether an element references user input. A value that passes through `Regex.escape` or
 * `Pattern.quote` is safe, also when a local value holds it.
 */
@InternalSecurityScannerApi
fun KtExpression.isUnescapedUserPattern(isTainted: (PsiElement) -> Boolean): Boolean =
    containsUnescaped(this, isTainted, resolve = true)

private fun containsUnescaped(
    element: PsiElement,
    isTainted: (PsiElement) -> Boolean,
    resolve: Boolean,
): Boolean =
    when {
      element is KtExpression && element.isEscapeCall() -> false
      element is KtNameReferenceExpression -> isNameTainted(element, isTainted, resolve)
      else -> element.children.any { containsUnescaped(it, isTainted, resolve) }
    }

private fun isNameTainted(
    name: KtNameReferenceExpression,
    isTainted: (PsiElement) -> Boolean,
    resolve: Boolean,
): Boolean {
  val local = if (resolve) name.resolveLocalValue() else name
  if (local === name) return isTainted(name)
  return containsUnescaped(local, isTainted, resolve = false)
}

private fun KtExpression.isEscapeCall(): Boolean =
    this is KtDotQualifiedExpression &&
        selectorName in ESCAPE_CALLS &&
        (receiverExpression as? KtNameReferenceExpression)?.getReferencedName() in ESCAPE_RECEIVERS
