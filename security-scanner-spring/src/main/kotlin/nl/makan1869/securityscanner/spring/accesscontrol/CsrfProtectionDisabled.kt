package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.enclosingLambdaCallName
import nl.makan1869.securityscanner.psi.isCallableReferenceTo
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

private val IGNORING_CALLS = setOf("ignoringRequestMatchers", "ignoringAntMatchers")
private val CATCH_ALL_PATTERNS = setOf("/**", "/*", "**")
private val MATCHER_CALLS = setOf("AntPathRequestMatcher", "antMatcher", "matcher", "pathPattern")
private val SAFE_METHODS = setOf("GET", "HEAD", "OPTIONS", "TRACE")

/**
 * Reports code that turns off the CSRF protection of Spring Security. Browser-facing applications
 * that use cookies or sessions for authentication need CSRF tokens. Turn off the protection only
 * for stateless APIs that never use ambient credentials. In that case, suppress this finding.
 * Explain why. See the OWASP Cross-Site Request Forgery Prevention Cheat Sheet.
 *
 * The rule also reports an `ignoringRequestMatchers` or `ignoringAntMatchers` call that ignores
 * every path, because it turns off the protection for the whole application. Examples are the
 * pattern for all paths, an `AntPathRequestMatcher` with that pattern, and
 * `AnyRequestMatcher.INSTANCE`. The rule does not report specific paths, for example one webhook
 * path.
 *
 * Noncompliant:
 * ```kotlin
 * http.csrf().disable()
 * http.csrf { it.disable() }
 * http.csrf(AbstractHttpConfigurer::disable)
 * http { csrf { disable() } }
 * http.csrf { it.ignoringRequestMatchers(AnyRequestMatcher.INSTANCE) }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.csrf { it.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) }
 * http.csrf { it.ignoringRequestMatchers("/webhooks/stripe") }
 * ```
 */
class CsrfProtectionDisabled(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Do not turn off CSRF protection.") {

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
      report(expression, "CSRF protection is disabled. This exposes session-based clients to CSRF.")
    } else if (expression.calleeName in IGNORING_CALLS && expression.ignoresEveryRequest()) {
      report(
          expression,
          "The configuration ignores CSRF protection for every request. " +
              "Ignore only specific paths, for " +
              "example /webhooks/**.",
      )
    }
  }

  private fun KtCallExpression.ignoresEveryRequest(): Boolean {
    val arguments = argumentExpressions
    if (arguments.any { it.isSafeMethod() }) return false
    return arguments.any { it.isCatchAllMatcher() }
  }

  private fun KtExpression.isSafeMethod(): Boolean =
      this is KtDotQualifiedExpression &&
          receiverExpression.text.endsWith("HttpMethod") &&
          selectorExpression?.text in SAFE_METHODS

  private fun KtExpression.isCatchAllMatcher(): Boolean {
    val calls =
        collectDescendantsOfType<KtCallExpression>() + listOfNotNull(this as? KtCallExpression)
    return constantStringValue() in CATCH_ALL_PATTERNS ||
        text == "AnyRequestMatcher.INSTANCE" ||
        calls.any { call ->
          call.calleeName in MATCHER_CALLS &&
              call.argumentExpressions.any { it.constantStringValue() in CATCH_ALL_PATTERNS }
        }
  }
}
