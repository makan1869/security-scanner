package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableReferenceExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLambdaArgument
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtParenthesizedExpression
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.getQualifiedExpressionForSelector

// The rules in this rule set work on the PSI only (no type resolution), so they match on simple
// names. These helpers make that matching the same in all rules.

/**
 * Simple name of the called function or constructor. An example is `disable` for
 * `http.csrf().disable()`.
 */
@InternalSecurityScannerApi
val KtCallExpression.calleeName: String?
  get() = (calleeExpression as? KtNameReferenceExpression)?.getReferencedName()

/**
 * The receiver of this call when it is the selector of a qualified expression. An example is
 * `http.csrf()` for the `disable()` call in `http.csrf().disable()`.
 */
@InternalSecurityScannerApi
val KtCallExpression.receiverExpression: KtExpression?
  get() = getQualifiedExpressionForSelector()?.receiverExpression

/** The simple name of the receiver: `x` for `x.foo()`, `bar` for `x.bar().foo()`. */
@InternalSecurityScannerApi
val KtCallExpression.receiverName: String?
  get() =
      when (val receiver = receiverExpression?.unwrapParentheses()) {
        is KtNameReferenceExpression -> receiver.getReferencedName()
        is KtCallExpression -> receiver.calleeName
        is KtDotQualifiedExpression -> receiver.selectorName
        is KtSafeQualifiedExpression -> receiver.selectorName
        else -> null
      }

/** The simple name of the selector of a qualified expression: `foo` for `a.b.foo()` / `a.foo`. */
@InternalSecurityScannerApi
val KtExpression.selectorName: String?
  get() =
      when (
          val selector =
              (this as? KtDotQualifiedExpression)?.selectorExpression
                  ?: (this as? KtSafeQualifiedExpression)?.selectorExpression
      ) {
        is KtCallExpression -> selector.calleeName
        is KtNameReferenceExpression -> selector.getReferencedName()
        else -> null
      }

/** All arguments of the call, including a trailing lambda, as expressions. */
@InternalSecurityScannerApi
val KtCallExpression.argumentExpressions: List<KtExpression>
  get() = valueArguments.mapNotNull { it.getArgumentExpression() }

/** The argument named [name], or the positional argument at [index] when not passed by name. */
@InternalSecurityScannerApi
fun KtCallExpression.argument(index: Int, name: String? = null): KtExpression? {
  if (name != null) {
    valueArguments
        .firstOrNull { it.getArgumentName()?.asName?.asString() == name }
        ?.let {
          return it.getArgumentExpression()
        }
  }
  return valueArguments
      .filterNot { it.isNamed() || it is KtLambdaArgument }
      .getOrNull(index)
      ?.getArgumentExpression()
}

/**
 * The name of the call whose lambda argument directly contains this call. An example is `csrf` for
 * the `disable()` call in `http { csrf { disable() } }`.
 */
@InternalSecurityScannerApi
val KtCallExpression.enclosingLambdaCallName: String?
  get() = enclosingLambdaCall?.calleeName

/** The call whose lambda argument directly contains this expression, if any. */
@InternalSecurityScannerApi
val KtExpression.enclosingLambdaCall: KtCallExpression?
  get() {
    val lambda = getParentOfType<KtLambdaExpression>(strict = true) ?: return null
    val argument = lambda.parent as? KtValueArgument ?: lambda.parent?.parent as? KtValueArgument
    return argument?.getParentOfType<KtCallExpression>(strict = true)
  }

/**
 * `true` if the expression is a callable reference to [name], for example
 * `AbstractHttpConfigurer::disable`.
 */
@InternalSecurityScannerApi
fun KtExpression.isCallableReferenceTo(name: String): Boolean =
    this is KtCallableReferenceExpression && callableReference.getReferencedName() == name

/** The expression without any number of enclosing parentheses. */
@InternalSecurityScannerApi
fun KtExpression.unwrapParentheses(): KtExpression {
  var current: KtExpression = this
  while (current is KtParenthesizedExpression) {
    current = current.expression ?: return current
  }
  return current
}

/** `true` for a string literal without any `$` interpolation. */
@InternalSecurityScannerApi
fun KtExpression.isConstantString(): Boolean {
  val expression = unwrapParentheses()
  return expression is KtStringTemplateExpression && !expression.hasInterpolation()
}

/** The text of a string literal without interpolation, or `null`. */
@InternalSecurityScannerApi
fun KtExpression.constantStringValue(): String? {
  val expression = unwrapParentheses()
  if (expression !is KtStringTemplateExpression || expression.hasInterpolation()) return null
  return expression.entries.joinToString("") { it.text }
}

/**
 * `true` if the expression builds a string from non-constant parts. This is a string template with
 * `$` expressions, or a `+` concatenation where at least one side is not a constant string literal.
 * This function does not count plain references (`query(sql)`) as dynamic. This keeps false
 * positives low.
 */
@InternalSecurityScannerApi
fun KtExpression.isDynamicString(): Boolean =
    when (val expression = unwrapParentheses()) {
      is KtStringTemplateExpression -> expression.hasInterpolation()
      is KtBinaryExpression ->
          expression.operationToken == KtTokens.PLUS &&
              listOfNotNull(expression.left, expression.right).let { operands ->
                operands.any { it.isDynamicString() } ||
                    operands.any { it.isConstantString() } &&
                        operands.any { !it.isConstantString() }
              }
      is KtDotQualifiedExpression ->
          expression.selectorName in setOf("format", "plus", "concat") &&
              (expression.receiverExpression.isDynamicString() ||
                  (expression.selectorExpression as? KtCallExpression)?.argumentExpressions?.any {
                    !it.isConstantString()
                  } == true)
      else -> false
    }

/** Short names of the annotations on this declaration, for example `PostMapping`. */
@InternalSecurityScannerApi
val KtAnnotated.annotationNames: Set<String>
  get() = annotationEntries.mapNotNullTo(mutableSetOf()) { it.shortName?.asString() }

/** `true` if this declaration has an annotation with one of the short [names]. */
@InternalSecurityScannerApi
fun KtAnnotated.hasAnnotation(vararg names: String): Boolean = annotationNames.any {
  it in names
}

/** The annotation with the short [name] on this declaration, or `null`. */
@InternalSecurityScannerApi
fun KtAnnotated.findAnnotation(name: String): KtAnnotationEntry? = annotationEntries.firstOrNull {
  it.shortName?.asString() == name
}

/**
 * The argument named [name] of an annotation, or its first positional argument for [name] `value`.
 */
@InternalSecurityScannerApi
fun KtAnnotationEntry.argument(name: String): KtExpression? =
    valueArguments
        .firstOrNull { it.getArgumentName()?.asName?.asString() == name }
        ?.getArgumentExpression()
        ?: if (name == "value") {
          valueArguments.firstOrNull { it.getArgumentName() == null }?.getArgumentExpression()
        } else {
          null
        }

/** `true` if the expression references one of the [names] (directly or inside a template). */
@InternalSecurityScannerApi
fun KtExpression.referencesAny(names: Set<String>): Boolean {
  if (names.isEmpty()) return false
  return this is KtNameReferenceExpression && getReferencedName() in names ||
      collectDescendantsOfType<KtNameReferenceExpression> { it.getReferencedName() in names }
          .isNotEmpty()
}
