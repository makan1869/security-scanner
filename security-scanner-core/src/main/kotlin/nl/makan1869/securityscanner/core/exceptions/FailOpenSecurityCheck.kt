package nl.makan1869.securityscanner.core.exceptions

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.caughtTypeName
import nl.makan1869.securityscanner.psi.continuesServletChain
import nl.makan1869.securityscanner.psi.failOpenMessage
import nl.makan1869.securityscanner.psi.failsOpen
import org.jetbrains.kotlin.psi.KtCatchClause

/**
 * Reports `catch` blocks that swallow a JDK or third-party security failure and carry on. The block
 * is empty, only logs, returns `true`, or continues the servlet filter chain (`chain.doFilter`).
 * Failing open turns a verification error into granted access.
 *
 * Rethrow the exception. Alternatively, return a denial or send an error status. The rule covers
 * `SecurityException`, `GeneralSecurityException`, `CertificateException`, `SSLException` and the
 * jjwt, auth0 and Nimbus JOSE exceptions. The `FailOpenSecurityCheck` rule of the Spring rule set
 * covers Spring Security exceptions.
 *
 * Noncompliant:
 * ```kotlin
 * try {
 *   jwtParser.parse(token)
 * } catch (e: JwtException) {
 *   log.warn("invalid token", e)
 *   chain.doFilter(request, response)
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * try {
 *   jwtParser.parse(token)
 * } catch (e: JwtException) {
 *   response.sendError(HttpServletResponse.SC_UNAUTHORIZED)
 *   return
 * }
 * ```
 */
class FailOpenSecurityCheck(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A10,
        "Do not swallow security failures. Fail closed.",
    ) {

  @Configuration("simple names of exception types that signal a failed security check")
  private val exceptionTypes: List<String> by
      config(
          listOf(
              "SecurityException",
              "GeneralSecurityException",
              "JwtException",
              "JWTVerificationException",
              "SignatureException",
              "ExpiredJwtException",
              "MalformedJwtException",
              "CertificateException",
              "SSLException",
              "JOSEException",
              "BadJOSEException",
          ),
      )

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  override fun visitCatchSection(catchClause: KtCatchClause) {
    super.visitCatchSection(catchClause)
    val type = catchClause.caughtTypeName ?: return
    if (
        type in exceptionTypes && catchClause.failsOpen(loggerNames) { it.continuesServletChain() }
    ) {
      report(catchClause, failOpenMessage(type))
    }
  }
}
