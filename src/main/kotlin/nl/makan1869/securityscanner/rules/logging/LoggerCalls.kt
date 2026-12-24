package nl.makan1869.securityscanner.rules.logging

import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression

/** Default for the `loggerNames` option of the logging rules: names of logger variables. */
internal const val DEFAULT_LOGGER_NAMES: String = "(?i)(log|logger|_?logger|LOG|LOGGER|kLogger)"

// Methods of SLF4J, kotlin-logging, Log4j and java.util.logging that write a log entry.
private val LOG_METHODS: Set<String> =
    setOf(
        "trace",
        "debug",
        "info",
        "warn",
        "error",
        "fatal",
        "log",
        "addArgument",
        "addKeyValue",
    )

// Simple names along a (possibly qualified) receiver chain: `log.atInfo()` gives `log, atInfo`.
private fun KtExpression?.chainNames(): List<String> =
    when (val expression = this?.unwrapParentheses()) {
      is KtNameReferenceExpression -> listOf(expression.getReferencedName())
      is KtCallExpression -> listOfNotNull(expression.calleeName)
      is KtQualifiedExpression ->
          expression.receiverExpression.chainNames() + expression.selectorExpression.chainNames()
      else -> emptyList()
    }

/**
 * `true` if this call writes a log entry on a receiver chain that contains a name matching
 * [loggers], e.g. `log.info(..)`, `logger.info { .. }` or `log.atInfo().addArgument(..)`.
 */
internal fun KtCallExpression.isLoggerCall(loggers: Regex): Boolean {
  if (calleeName !in LOG_METHODS) return false
  val receiver = (parent as? KtQualifiedExpression)?.receiverExpression
  return receiver.chainNames().any { loggers.matches(it) }
}
