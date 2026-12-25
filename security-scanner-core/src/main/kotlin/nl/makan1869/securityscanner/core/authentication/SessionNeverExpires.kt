package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantLongValue
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports sessions that never expire or that last too long. The rule examines
 * `session.setMaxInactiveInterval(n)` and `session.maxInactiveInterval = n` with a literal `n` that
 * is zero or negative, or larger than `maximumSeconds`. It also examines
 * `setDefaultMaxInactiveInterval(..)` on a receiver with `session` or `repository` in its name,
 * with a `Duration` or a number of seconds.
 *
 * A session that does not expire stays valid after the user stops using it. An attacker can use a
 * stolen session id for a long time. Read the OWASP Session Management Cheat Sheet. Set a short
 * idle timeout.
 *
 * Noncompliant:
 * ```kotlin
 * session.setMaxInactiveInterval(-1)
 * repository.setDefaultMaxInactiveInterval(Duration.ZERO)
 * ```
 *
 * Compliant:
 * ```kotlin
 * session.setMaxInactiveInterval(1800)
 * repository.setDefaultMaxInactiveInterval(Duration.ofMinutes(30))
 * ```
 */
class SessionNeverExpires(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Make sessions expire after a limited idle time.",
    ) {

  @Configuration("Largest accepted session timeout in seconds.")
  private val maximumSeconds: Int by config(DEFAULT_MAXIMUM_SECONDS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val receiver = expression.receiverName.orEmpty()
    val seconds =
        when (expression.calleeName) {
          "setMaxInactiveInterval" ->
              expression.argument(0)?.constantLongValue().takeIf { isSession(receiver) }
          "setDefaultMaxInactiveInterval" ->
              expression.argument(0)?.let(::secondsOf).takeIf { isSessionHolder(receiver) }
          else -> null
        }
    check(expression, seconds)
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val left = expression.left as? KtDotQualifiedExpression
    val right = expression.right
    val receiver = left?.receiverExpression?.text?.substringAfterLast('.').orEmpty()
    val seconds =
        when {
          expression.operationToken != KtTokens.EQ || right == null -> null
          left?.selectorName == "maxInactiveInterval" && isSession(receiver) ->
              right.constantLongValue()
          left?.selectorName == "defaultMaxInactiveInterval" && isSessionHolder(receiver) ->
              secondsOf(right)
          else -> null
        }
    check(expression, seconds)
  }

  private fun check(element: KtExpression, seconds: Long?) {
    if (seconds != null && seconds <= 0) {
      report(
          element,
          "This session never expires. Set a positive timeout of at most $maximumSeconds seconds.",
      )
    } else if (seconds != null && seconds > maximumSeconds) {
      report(
          element,
          "This session timeout is longer than $maximumSeconds seconds. Use a shorter timeout.",
      )
    }
  }

  private fun isSession(name: String) = name.contains(SESSION, ignoreCase = true)

  private fun isSessionHolder(name: String) =
      isSession(name) || name.contains("repository", ignoreCase = true)

  private fun secondsOf(argument: KtExpression): Long? {
    val unwrapped = argument.unwrapParentheses()
    val qualified = unwrapped as? KtDotQualifiedExpression
    val call = qualified?.selectorExpression as? KtCallExpression
    val factor = DURATION_FACTORS[call?.calleeName]
    return when {
      unwrapped.text.endsWith("Duration.ZERO") -> 0
      qualified == null -> unwrapped.constantLongValue()
      qualified.receiverExpression.text == "Duration" && factor != null ->
          call?.argument(0)?.constantLongValue()?.let { it * factor }
      else -> null
    }
  }

  private companion object {
    const val DEFAULT_MAXIMUM_SECONDS = 86_400
    const val SESSION = "session"
    const val SECONDS_PER_MINUTE = 60L
    const val SECONDS_PER_HOUR = 3_600L
    const val SECONDS_PER_DAY = 86_400L
    val DURATION_FACTORS =
        mapOf(
            "ofSeconds" to 1L,
            "ofMinutes" to SECONDS_PER_MINUTE,
            "ofHours" to SECONDS_PER_HOUR,
            "ofDays" to SECONDS_PER_DAY,
        )
  }
}
