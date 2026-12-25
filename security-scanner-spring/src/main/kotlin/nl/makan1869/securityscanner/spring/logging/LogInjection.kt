package nl.makan1869.securityscanner.spring.logging

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isDynamicString
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.spring.isUserInputHandler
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
 * Reports request handlers, Spring Shell commands (`@ShellMethod` or `@Command`), Spring for
 * GraphQL handlers and STOMP message handlers (`@MessageMapping`). The rule reports them when they
 * interpolate or concatenate user input directly into a log message (log injection / log forging).
 * An attacker can add CR/LF characters to forge log lines. Pass the value as a parameter of a
 * structured logging call. Alternatively, sanitize it first.
 *
 * The rule does not report parameterized placeholders (`{}`), to keep the noise low. The rule does
 * not report values that pass through a function whose name contains `sanitize`, `escape`, `encode`
 * or `replace`.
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
        "Do not put user input into log messages.",
    ) {

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (!expression.isLoggerCall(loggerNames)) return
    val handler = expression.getParentOfType<KtNamedFunction>(strict = true)
    if (handler == null || !handler.isUserInputHandler()) return
    val inputs = expression.userInputParameterNames()
    val message = expression.messageExpressions().firstOrNull { it.interpolatesUnsanitized(inputs) }
    if (message != null) {
      report(
          expression,
          "The code interpolates user input into a log message. This allows log forging. " +
              "Use a {} placeholder argument. Alternatively, sanitize the value first.",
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
