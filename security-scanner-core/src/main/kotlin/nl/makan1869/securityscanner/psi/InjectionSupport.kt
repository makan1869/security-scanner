package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/** Names of all `const val` properties declared in the file of this element. */
@InternalSecurityScannerApi
fun PsiElement.constantNames(): Set<String> =
    containingFile
        .collectDescendantsOfType<KtProperty> { it.hasModifier(KtTokens.CONST_KEYWORD) }
        .mapNotNullTo(mutableSetOf()) { it.name }

/** `true` for literals, constant strings and references to a `const val` of [constants]. */
@InternalSecurityScannerApi
fun KtExpression.isConstantLike(constants: Set<String>): Boolean =
    when (val expression = unwrapParentheses()) {
      is KtConstantExpression -> true
      is KtStringTemplateExpression ->
          expression.entries.all { it !is KtStringTemplateEntryWithExpression } ||
              expression.entries.filterIsInstance<KtStringTemplateEntryWithExpression>().all {
                it.expression?.isConstantLike(constants) == true
              }
      is KtNameReferenceExpression -> expression.getReferencedName() in constants
      is KtDotQualifiedExpression -> expression.selectorName in constants
      is KtBinaryExpression ->
          expression.operationToken == KtTokens.PLUS &&
              expression.left?.isConstantLike(constants) == true &&
              expression.right?.isConstantLike(constants) == true
      else -> false
    }

/**
 * One step of data flow. For a reference to a local property of the enclosing function, it gives
 * the initializer. For any other expression, it gives the expression itself.
 */
@InternalSecurityScannerApi
fun KtExpression.resolveLocalValue(): KtExpression {
  val expression = unwrapParentheses()
  val function = expression.getParentOfType<KtNamedFunction>(strict = true)
  return if (expression is KtNameReferenceExpression && function != null) {
    val name = expression.getReferencedName()
    val local = function.collectDescendantsOfType<KtProperty> { it.isLocal && it.name == name }
    local.singleOrNull()?.initializer ?: expression
  } else {
    expression
  }
}

/**
 * Splits a string template, `+` concatenation or `format` call into its literal text and its
 * non-constant parts. Gives `null` for any other expression or when nothing is dynamic.
 */
@InternalSecurityScannerApi
fun KtExpression.dynamicStringParts(): StringParts? {
  val expression = unwrapParentheses()
  val composed =
      expression is KtStringTemplateExpression && expression.hasInterpolation() ||
          expression is KtBinaryExpression && expression.operationToken == KtTokens.PLUS ||
          expression.isFormatCall()
  if (!composed) return null
  val literal = StringBuilder()
  val parts = mutableListOf<KtExpression>()
  collectParts(expression, literal, parts)
  val constants = constantNames()
  val dynamic = parts.filterNot { it.isConstantLike(constants) }
  return if (dynamic.isEmpty()) null else StringParts(literal.toString(), dynamic)
}

private fun KtExpression.isFormatCall(): Boolean =
    this is KtDotQualifiedExpression && selectorName == "format"

private fun collectParts(
    expression: KtExpression,
    literal: StringBuilder,
    parts: MutableList<KtExpression>,
) {
  when (val unwrapped = expression.unwrapParentheses()) {
    is KtStringTemplateExpression ->
        unwrapped.entries.forEach { entry ->
          if (entry is KtStringTemplateEntryWithExpression) {
            entry.expression?.let(parts::add)
          } else {
            literal.append(entry.text)
          }
        }
    is KtBinaryExpression ->
        if (unwrapped.operationToken == KtTokens.PLUS) {
          unwrapped.left?.let { collectParts(it, literal, parts) }
          unwrapped.right?.let { collectParts(it, literal, parts) }
        } else {
          parts.add(unwrapped)
        }
    is KtDotQualifiedExpression ->
        if (unwrapped.isFormatCall()) {
          collectFormatParts(unwrapped, literal, parts)
        } else {
          parts.add(unwrapped)
        }
    else -> parts.add(unwrapped)
  }
}

private fun collectFormatParts(
    format: KtDotQualifiedExpression,
    literal: StringBuilder,
    parts: MutableList<KtExpression>,
) {
  val arguments = (format.selectorExpression as? KtCallExpression)?.argumentExpressions.orEmpty()
  val receiver = format.receiverExpression.unwrapParentheses()
  val template: KtExpression?
  val rest: List<KtExpression>
  if (receiver is KtNameReferenceExpression && receiver.getReferencedName() == "String") {
    template = arguments.firstOrNull()
    rest = arguments.drop(1)
  } else {
    template = receiver
    rest = arguments
  }
  template?.let { collectParts(it, literal, parts) }
  parts.addAll(rest)
}

/** `true` if the expression is a call to one of [names], for example `HtmlUtils.htmlEscape(x)`. */
@InternalSecurityScannerApi
fun KtExpression.isCallTo(names: Set<String>): Boolean =
    when (val expression = unwrapParentheses()) {
      is KtCallExpression -> expression.calleeName in names
      is KtDotQualifiedExpression -> expression.selectorName in names
      else -> false
    }

/**
 * `true` if the file of this element imports one of the [packages] or a type below it. Star imports
 * such as `org.jooq.*` also count.
 */
@InternalSecurityScannerApi
fun PsiElement.importsAny(vararg packages: String): Boolean {
  val file = containingFile as? KtFile ?: return false
  return file.importDirectives.any { directive ->
    val imported = directive.importedFqName?.asString()
    imported != null && packages.any { imported == it || imported.startsWith("$it.") }
  }
}

/**
 * `true` if this expression builds an LDAP distinguished name from dynamic parts, for example
 * `"uid=$name,ou=x"`. The function follows one local `val`. At least one dynamic part must not be a
 * call to one of the [encoders]. The literal text must contain an `=`. If not, the string is not a
 * name.
 */
@InternalSecurityScannerApi
fun KtExpression.hasUnencodedDynamicDn(encoders: Set<String>): Boolean {
  val parts = resolveLocalValue().dynamicStringParts() ?: return false
  return '=' in parts.literal && parts.dynamic.any { !it.isCallTo(encoders) }
}
