package nl.makan1869.securityscanner.quarkus.logging

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isDynamicString
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.quarkus.isMessagingHandler
import nl.makan1869.securityscanner.quarkus.isRequestHandler
import nl.makan1869.securityscanner.quarkus.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports request handlers, GraphQL operations and WebSocket message handlers that interpolate or
 * concatenate user input directly into a log message (log injection / log forging). An attacker can
 * add CR/LF characters to forge log lines. Pass the value as a placeholder argument (`infof("user
 * %s", name)`, `infov("user {0}", name)`). Alternatively, sanitize it first. The rule does not
 * report values that pass through a function whose name contains `sanitize`, `escape`, `encode` or
 * `replace`. The rule recognizes the static `Log` of Quarkus, JBoss Logging and the other loggers
 * of the core rule set.
 *
 * Noncompliant:
 * ```kotlin
 * @GET
 * fun search(@RestQuery q: String): String {
 *   Log.info("Search for $q")
 *   log.infof("Search for " + q)
 *   return "ok"
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GET
 * fun search(@RestQuery q: String): String {
 *   log.infof("Search for %s", q)
 *   Log.infov("Search for {0}", q)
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
    if (!expression.isLogCall()) return
    val handler = expression.getParentOfType<KtNamedFunction>(strict = true)
    if (handler == null || !(handler.isRequestHandler() || handler.isMessagingHandler())) return
    val inputs = expression.userInputParameterNames()
    if (expression.messageExpressions().any { it.interpolatesUnsanitized(inputs) }) {
      report(
          expression,
          "The code interpolates user input into a log message. This allows log forging. " +
              "Use a placeholder argument. Alternatively, sanitize the value first.",
      )
    }
  }

  private fun KtCallExpression.isLogCall(): Boolean =
      isLoggerCall(loggerNames) ||
          calleeName in JBOSS_METHODS && receiverName?.let(loggerNames::matches) == true

  // The message of the log call: its first argument (the second one after a throwable), or the
  // body of its lambda.
  private fun KtCallExpression.messageExpressions(): List<KtExpression> {
    val arguments = valueArguments.mapNotNull { it.getArgumentExpression() }
    val lambda = arguments.lastOrNull() as? KtLambdaExpression
    val positional = arguments.filterNot { it is KtLambdaExpression }
    val first = positional.firstOrNull()
    val message =
        if (first is KtStringTemplateExpression || first == null || first.isDynamicString()) {
          listOfNotNull(first)
        } else {
          listOfNotNull(positional.getOrNull(1))
        }
    return message + lambda?.bodyExpression?.statements.orEmpty()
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
    val JBOSS_METHODS =
        listOf("trace", "debug", "info", "warn", "error", "fatal").flatMap {
          listOf("${it}f", "${it}v")
        }
  }
}
