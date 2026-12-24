package nl.makan1869.securityscanner.spring.logging

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isDynamicString
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import nl.makan1869.securityscanner.spring.isShellCommand
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports request handlers and Spring Shell commands (`@ShellMethod` or `@Command`) that
 * interpolate or concatenate user input directly into a log message (log injection / log forging).
 * An attacker can add CR/LF characters to forge log lines. Pass the value as a parameter of a
 * structured logging call, or sanitize it first. Parameterized placeholders (`{}`) are not
 * reported, to keep the noise low. Values passed through a function whose name contains `sanitize`,
 * `escape`, `encode` or `replace` are not reported.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/search")
 * fun search(@RequestParam q: String): String {
 *   log.info("Search for $q")
 *   log.info("Search for " + q)
 *   return "ok"
 * }
 *
 * @ShellMethod("Delete an entry")
 * fun delete(name: String) = log.info("deleting $name")
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/search")
 * fun search(@RequestParam q: String): String {
 *   log.info("Search for {}", q)
 *   log.info("Search for ${sanitize(q)}")
 *   return "ok"
 * }
 * ```
 */
class LogInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A09,
        "User input should not be interpolated into log messages.",
    ) {

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (!expression.isLoggerCall(loggerNames)) return
    val handler = expression.getParentOfType<KtNamedFunction>(strict = true)
    if (
        handler == null ||
            !(handler.hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) ||
                handler.isShellCommand())
    ) {
      return
    }
    val inputs = expression.userInputParameterNames()
    val message = expression.messageExpressions().firstOrNull { it.interpolatesUnsanitized(inputs) }
    if (message != null) {
      report(
          expression,
          "User input is interpolated into a log message, which allows log forging; " +
              "use a {} placeholder argument or sanitize the value first.",
      )
    }
  }

  // The message of the log call: its first positional argument or the body of its lambda.
  private fun KtCallExpression.messageExpressions(): List<KtExpression> {
    val first = valueArguments.firstOrNull()?.getArgumentExpression()
    val lambda = valueArguments.lastOrNull()?.getArgumentExpression() as? KtLambdaExpression
    return listOfNotNull(first.takeUnless { it is KtLambdaExpression }) +
        lambda?.bodyExpression?.statements.orEmpty()
  }

  private fun KtExpression.interpolatesUnsanitized(inputs: Set<String>): Boolean =
      isDynamicString() &&
          (listOf(this) + collectDescendantsOfType<KtExpression>())
              .filterIsInstance<KtNameReferenceExpression>()
              .any { it.getReferencedName() in inputs && !it.isSanitized(this) }

  private fun KtNameReferenceExpression.isSanitized(root: KtExpression): Boolean =
      parents
          .takeWhile { it !== root.parent }
          .any {
            it is KtCallExpression && SANITIZERS.containsMatchIn(it.calleeName.orEmpty()) ||
                it is KtQualifiedExpression && SANITIZERS.containsMatchIn(it.selectorName.orEmpty())
          }

  private companion object {
    val SANITIZERS = Regex("(?i)(sanitize|escape|encode|replace)")
  }
}
