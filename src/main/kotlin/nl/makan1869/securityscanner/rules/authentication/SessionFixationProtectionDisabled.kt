package nl.makan1869.securityscanner.rules.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argumentExpressions
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.enclosingLambdaCallName
import nl.makan1869.securityscanner.internal.isCallableReferenceTo
import nl.makan1869.securityscanner.internal.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports disabling Spring Security's session fixation protection. Without it, an attacker who
 * planted a session id before login keeps access to the authenticated session. Prefer
 * `migrateSession()` (the default) or `changeSessionId()`.
 *
 * Noncompliant:
 * ```kotlin
 * http.sessionManagement().sessionFixation().none()
 * http.sessionManagement { it.sessionFixation { fixation -> fixation.none() } }
 * http { sessionManagement { sessionFixation { none() } } }
 * val strategy = NullAuthenticatedSessionStrategy()
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.sessionManagement { it.sessionFixation { fixation -> fixation.changeSessionId() } }
 * ```
 */
class SessionFixationProtectionDisabled(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Session fixation protection should not be disabled.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val disablesProtection =
        when (expression.calleeName) {
          NONE ->
              expression.receiverName == SESSION_FIXATION ||
                  expression.enclosingLambdaCallName == SESSION_FIXATION
          SESSION_FIXATION -> expression.argumentExpressions.any { it.isCallableReferenceTo(NONE) }
          "NullAuthenticatedSessionStrategy" -> true
          else -> false
        }
    if (disablesProtection) {
      report(
          expression,
          "Session fixation protection is disabled; use migrateSession() or changeSessionId().",
      )
    }
  }

  private companion object {
    const val NONE = "none"
    const val SESSION_FIXATION = "sessionFixation"
  }
}
