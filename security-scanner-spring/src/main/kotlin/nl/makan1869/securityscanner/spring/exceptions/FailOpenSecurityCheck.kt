package nl.makan1869.securityscanner.spring.exceptions

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.BASE_FAIL_CLOSED_CALLS
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.caughtTypeName
import nl.makan1869.securityscanner.psi.continuesReactiveChain
import nl.makan1869.securityscanner.psi.continuesServletChain
import nl.makan1869.securityscanner.psi.failOpenMessage
import nl.makan1869.securityscanner.psi.failsOpen
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause

/**
 * Reports `catch` blocks that swallow a Spring Security failure and carry on: the block is empty,
 * only logs, returns `true`, or continues the filter chain (`chain.doFilter(...)` or the WebFlux
 * `chain.filter(exchange)`). Failing open turns an authentication error into granted access.
 * Rethrow, return a denial, send an error status, call the `AuthenticationEntryPoint` (`commence`)
 * or `SecurityContextHolder.clearContext()` instead. Covers `AuthenticationException`,
 * `AccessDeniedException`, `BadCredentialsException` and `InvalidBearerTokenException`; JDK and
 * third-party exceptions are covered by the `FailOpenSecurityCheck` rule of the core rule set.
 *
 * Noncompliant:
 * ```kotlin
 * try {
 *   authenticationManager.authenticate(token)
 * } catch (e: AuthenticationException) {
 *   log.warn("authentication failed", e)
 *   chain.doFilter(request, response)
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * try {
 *   authenticationManager.authenticate(token)
 * } catch (e: AuthenticationException) {
 *   SecurityContextHolder.clearContext()
 *   entryPoint.commence(request, response, e)
 * }
 * ```
 */
class FailOpenSecurityCheck(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A10,
        "Security failures should not be swallowed; fail closed.",
    ) {

  @Configuration("simple names of exception types that signal a failed security check")
  private val exceptionTypes: List<String> by
      config(
          listOf(
              "AuthenticationException",
              "AccessDeniedException",
              "BadCredentialsException",
              "InvalidBearerTokenException",
          ),
      )

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  override fun visitCatchSection(catchClause: KtCatchClause) {
    super.visitCatchSection(catchClause)
    val type = catchClause.caughtTypeName ?: return
    if (
        type in exceptionTypes &&
            catchClause.failsOpen(loggerNames, FAIL_CLOSED_CALLS) { it.continuesChain() }
    ) {
      report(catchClause, failOpenMessage(type))
    }
  }

  private fun KtCallExpression.continuesChain() =
      continuesServletChain() || continuesReactiveChain()

  private companion object {
    val FAIL_CLOSED_CALLS = BASE_FAIL_CLOSED_CALLS + setOf("commence", "clearContext")
  }
}
