package nl.makan1869.securityscanner.core.exceptions

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.simpleTypeName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtThrowExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * Reports `catch` blocks that swallow a security failure and carry on: the block is empty, only
 * logs, returns `true`, or continues the filter chain. Failing open turns an authentication or
 * verification error into granted access. Rethrow, return a denial, send an error status, or call
 * the `AuthenticationEntryPoint` instead.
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
        "Security failures should not be swallowed; fail closed.",
    ) {

  @Configuration("simple names of exception types that signal a failed security check")
  private val exceptionTypes: List<String> by
      config(
          listOf(
              "AuthenticationException",
              "AccessDeniedException",
              "BadCredentialsException",
              "SecurityException",
              "GeneralSecurityException",
              "JwtException",
              "JWTVerificationException",
              "SignatureException",
              "ExpiredJwtException",
              "MalformedJwtException",
              "InvalidBearerTokenException",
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
    val type = catchClause.catchParameter?.typeReference?.text?.simpleTypeName()
    val body = catchClause.catchBody ?: return
    if (type !in exceptionTypes || body.failsClosed()) return
    val statements = (body as? KtBlockExpression)?.statements.orEmpty()
    val failsOpen =
        statements.all { it.isLogOnly() } ||
            body.collectDescendantsOfType<KtReturnExpression> { it.returnsTrue() }.isNotEmpty() ||
            body
                .collectDescendantsOfType<KtCallExpression> { it.continuesFilterChain() }
                .isNotEmpty()
    if (failsOpen) {
      report(
          catchClause,
          "'$type' is swallowed and execution continues; fail closed by rethrowing, " +
              "returning a denial or sending an error status.",
      )
    }
  }

  private fun KtExpression.isLogOnly(): Boolean {
    val call = this as? KtCallExpression ?: (this as? KtQualifiedExpression)?.selectorCall()
    return call != null && (call.isLoggerCall(loggerNames) || call.calleeName == "printStackTrace")
  }

  private fun KtQualifiedExpression.selectorCall(): KtCallExpression? =
      selectorExpression as? KtCallExpression

  private fun KtExpression.failsClosed(): Boolean =
      collectDescendantsOfType<KtThrowExpression>().isNotEmpty() ||
          collectDescendantsOfType<KtReturnExpression> { it.returnsDenial() }.isNotEmpty() ||
          collectDescendantsOfType<KtCallExpression> { it.calleeName in DENY_CALLS }.isNotEmpty() ||
          collectDescendantsOfType<KtBinaryExpression> { it.assignsStatus() }.isNotEmpty()

  private fun KtReturnExpression.returnsTrue(): Boolean =
      (returnedExpression as? KtConstantExpression)?.text == "true"

  // A bare `return` or a return of anything but `true`.
  private fun KtReturnExpression.returnsDenial(): Boolean = !returnsTrue()

  private fun KtBinaryExpression.assignsStatus(): Boolean =
      operationToken == KtTokens.EQ && (left as? KtQualifiedExpression)?.selectorName == "status"

  private fun KtCallExpression.continuesFilterChain(): Boolean =
      calleeName == "doFilter" ||
          calleeName == "filter" && CHAIN.containsMatchIn(receiverName.orEmpty())

  private companion object {
    val DENY_CALLS = setOf("sendError", "setStatus", "commence", "clearContext")
    val CHAIN = Regex("(?i)chain")
  }
}
