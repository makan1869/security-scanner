package nl.makan1869.securityscanner.rules.accesscontrol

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
 * Reports disabling Spring Security's CSRF protection. Browser-facing applications that rely on
 * cookies or sessions for authentication need CSRF tokens; only disable it for stateless APIs that
 * never use ambient credentials, and suppress this finding with a justification in that case.
 *
 * Noncompliant:
 * ```kotlin
 * http.csrf().disable()
 * http.csrf { it.disable() }
 * http.csrf(AbstractHttpConfigurer::disable)
 * http { csrf { disable() } }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.csrf { it.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) }
 * ```
 */
class CsrfProtectionDisabled(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "CSRF protection should not be disabled.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val disablesCsrf =
        when {
          expression.calleeName == "disable" ->
              expression.receiverName == "csrf" || expression.enclosingLambdaCallName == "csrf"
          expression.calleeName == "csrf" ->
              expression.argumentExpressions.any { it.isCallableReferenceTo("disable") }
          else -> false
        }
    if (disablesCsrf) {
      report(expression, "CSRF protection is disabled; this exposes session-based clients to CSRF.")
    }
  }
}
