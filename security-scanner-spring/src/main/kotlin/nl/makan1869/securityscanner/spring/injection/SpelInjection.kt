package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantNames
import nl.makan1869.securityscanner.psi.isConstantLike
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports Spring Expression Language (SpEL) injection risks. The rule reports the parsing of a
 * non-constant expression. It also reports evaluation with a `StandardEvaluationContext`, which
 * allows arbitrary type and method access.
 *
 * Noncompliant:
 * ```kotlin
 * SpelExpressionParser().parseExpression(userInput)
 * val context = StandardEvaluationContext(root)
 * ```
 *
 * Compliant:
 * ```kotlin
 * parser.parseExpression("name")
 * val context = SimpleEvaluationContext.forReadOnlyDataBinding().build()
 * ```
 */
class SpelInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Do not build SpEL expressions from input.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    when (expression.calleeName) {
      "parseExpression",
      "parseRaw" -> {
        val argument = expression.argument(0, "expressionString")
        if (argument != null && !argument.isConstantLike(expression.constantNames())) {
          report(
              expression,
              "SpEL expression is not a constant. Evaluating it allows remote code execution. " +
                  "Never parse input as SpEL.",
          )
        }
      }
      "StandardEvaluationContext" -> {
        report(
            expression,
            "StandardEvaluationContext allows arbitrary type and method access. Use " +
                "SimpleEvaluationContext.forReadOnlyDataBinding() instead.",
        )
      }
    }
  }
}
