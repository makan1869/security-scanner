package nl.makan1869.securityscanner.spring.injection

import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.unwrapParentheses
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers of the ViewNameInjection rule: they find view handlers and the user input in view names.

private val VIEW_PARAMETER_ANNOTATIONS =
    arrayOf("RequestParam", "PathVariable", "RequestHeader", "CookieValue", "ModelAttribute")
private val VALIDATION_CALLS = setOf("require", "check", "assert")
private val PREFIXES_FOR_OTHER_RULE = listOf("redirect:", "forward:")
private const val MAX_DEPTH = 2

/** The closest enclosing view handler of this element, or `null`. */
internal fun KtExpression.enclosingViewHandler(): KtNamedFunction? {
  var function = getParentOfType<KtNamedFunction>(strict = false)
  while (function != null && !function.isViewHandler()) {
    function = function.getParentOfType<KtNamedFunction>(strict = true)
  }
  return function
}

/** `true` for a mapped handler of a `@Controller` class that renders a view. */
internal fun KtNamedFunction.isViewHandler(): Boolean {
  val owner = getParentOfType<KtClass>(strict = true)
  return hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) &&
      !hasAnnotation("ResponseBody") &&
      owner != null &&
      owner.hasAnnotation("Controller") &&
      !owner.hasAnnotation("RestController", "ResponseBody")
}

/** The expression body and the `return` values of this function (not of nested functions). */
internal fun KtNamedFunction.returnedExpressions(): List<KtExpression> {
  val body = bodyExpression.takeIf { !hasBlockBody() }
  val returns =
      collectDescendantsOfType<KtReturnExpression>()
          .filter {
            it.getTargetLabel() == null &&
                it.getParentOfType<KtNamedFunction>(strict = true) === this
          }
          .mapNotNull { it.returnedExpression }
  return listOfNotNull(body) + returns
}

/** `true` if this view name contains a request value that the handler does not validate. */
internal fun KtExpression.isUserControlledView(function: KtNamedFunction): Boolean {
  val parameters = function.unvalidatedParameterNames()
  return parameters.isNotEmpty() && isUserControlled(function, parameters, 0)
}

private fun KtNamedFunction.unvalidatedParameterNames(): Set<String> {
  val names =
      valueParameters
          .filter {
            it.hasAnnotation(*VIEW_PARAMETER_ANNOTATIONS) &&
                it.typeReference?.text?.trimEnd('?') == "String"
          }
          .mapNotNullTo(mutableSetOf()) { it.name }
  val examined = examinedText()
  return names.filterNotTo(mutableSetOf()) { name ->
    Regex("\\b${Regex.escape(name)}\\b").containsMatchIn(examined)
  }
}

private fun KtNamedFunction.examinedText(): String {
  val conditions = mutableListOf<String?>()
  collectDescendantsOfType<KtIfExpression>().forEach { conditions += it.condition?.text }
  collectDescendantsOfType<KtWhenExpression>().forEach { whenExpression ->
    conditions += whenExpression.subjectExpression?.text
    whenExpression.entries.forEach { entry -> entry.conditions.forEach { conditions += it.text } }
  }
  collectDescendantsOfType<KtCallExpression>()
      .filter { it.calleeName in VALIDATION_CALLS }
      .forEach { conditions += it.text }
  return conditions.filterNotNull().joinToString("\n")
}

private fun KtExpression.isUserControlled(
    function: KtNamedFunction,
    parameters: Set<String>,
    depth: Int,
): Boolean =
    depth <= MAX_DEPTH &&
        when (val expression = unwrapParentheses()) {
          is KtNameReferenceExpression ->
              function.localInitializer(expression.getReferencedName())?.let {
                it.isUserControlled(function, parameters, depth + 1)
              } ?: (expression.getReferencedName() in parameters)
          is KtDotQualifiedExpression ->
              expression.receiverExpression.isUserControlled(function, parameters, depth)
          is KtSafeQualifiedExpression ->
              expression.receiverExpression.isUserControlled(function, parameters, depth)
          is KtStringTemplateExpression ->
              expression.templateIsUserControlled(function, parameters, depth)
          is KtBinaryExpression -> expression.concatIsUserControlled(function, parameters, depth)
          else -> false
        }

private fun KtStringTemplateExpression.templateIsUserControlled(
    function: KtNamedFunction,
    parameters: Set<String>,
    depth: Int,
): Boolean =
    entries.firstOrNull()?.text?.startsWithOtherRulePrefix() != true &&
        entries.filterIsInstance<KtStringTemplateEntryWithExpression>().any {
          it.expression?.isUserControlled(function, parameters, depth) == true
        }

private fun KtBinaryExpression.concatIsUserControlled(
    function: KtNamedFunction,
    parameters: Set<String>,
    depth: Int,
): Boolean {
  var leftmost: KtExpression? = this
  while (leftmost is KtBinaryExpression && leftmost.operationToken == KtTokens.PLUS) {
    leftmost = leftmost.left?.unwrapParentheses()
  }
  val first = (leftmost as? KtStringTemplateExpression)?.entries?.firstOrNull()?.text
  return operationToken == KtTokens.PLUS &&
      first?.startsWithOtherRulePrefix() != true &&
      listOfNotNull(left, right).any { it.isUserControlled(function, parameters, depth) }
}

private fun String.startsWithOtherRulePrefix(): Boolean = PREFIXES_FOR_OTHER_RULE.any {
  startsWith(it)
}

// The initializer of the local `val` with this name, unless it is a conditional expression.
private fun KtNamedFunction.localInitializer(name: String): KtExpression? =
    collectDescendantsOfType<KtProperty> { it.isLocal && it.name == name }
        .singleOrNull()
        ?.initializer
        ?.takeIf { it !is KtIfExpression && it !is KtWhenExpression }
