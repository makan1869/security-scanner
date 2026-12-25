package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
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

/** Calls that deny a request without any framework knowledge: `sendError` and `setStatus`. */
@InternalSecurityScannerApi
val BASE_FAIL_CLOSED_CALLS: Set<String> = setOf("sendError", "setStatus")

/** Simple name of the exception type caught by this clause, or `null` without a typed parameter. */
@InternalSecurityScannerApi
val KtCatchClause.caughtTypeName: String?
  get() = catchParameter?.typeReference?.text?.simpleTypeName()

/** `true` for the servlet continuation `chain.doFilter(...)` / `filterChain.doFilter(...)`. */
@InternalSecurityScannerApi
fun KtCallExpression.continuesServletChain(): Boolean = calleeName == "doFilter"

/** `true` for the reactive continuation `chain.filter(exchange)` on a variable named like chain. */
@InternalSecurityScannerApi
fun KtCallExpression.continuesReactiveChain(): Boolean =
    calleeName == "filter" && CHAIN.containsMatchIn(receiverName.orEmpty())

/**
 * `true` if the catch body swallows the failure and carries on. A body fails open when it is empty
 * or only logs, returns `true`, or [continuesChain] accepts one of its calls. A body fails closed
 * when it rethrows, returns anything but `true` (including a bare `return`), assigns a `status`, or
 * calls one of [failClosedCalls]. The rule never reports such a body.
 *
 * @param loggerNames names of logger variables, see [isLoggerCall]
 * @param failClosedCalls names of calls that deny the request
 * @param continuesChain recognizes a call that passes the request to the rest of the chain
 */
@InternalSecurityScannerApi
fun KtCatchClause.failsOpen(
    loggerNames: Regex,
    failClosedCalls: Set<String> = BASE_FAIL_CLOSED_CALLS,
    continuesChain: (KtCallExpression) -> Boolean,
): Boolean {
  val body = catchBody
  val statements = (body as? KtBlockExpression)?.statements.orEmpty()
  return body != null &&
      !body.failsClosed(failClosedCalls) &&
      (statements.all { it.isLogOnly(loggerNames) } ||
          body.collectDescendantsOfType<KtReturnExpression> { it.returnsTrue() }.isNotEmpty() ||
          body.collectDescendantsOfType<KtCallExpression> { continuesChain(it) }.isNotEmpty())
}

/** Report message shared by the fail-open rules. */
@InternalSecurityScannerApi
fun failOpenMessage(type: String): String =
    "The code swallows '$type' and execution continues. Fail closed: rethrow the exception, " +
        "return a denial or send an error status."

private val CHAIN = Regex("(?i)chain")

private fun KtExpression.isLogOnly(loggerNames: Regex): Boolean {
  val call = this as? KtCallExpression ?: (this as? KtQualifiedExpression)?.selectorExpression
  return call is KtCallExpression &&
      (call.isLoggerCall(loggerNames) || call.calleeName == "printStackTrace")
}

private fun KtExpression.failsClosed(failClosedCalls: Set<String>): Boolean =
    collectDescendantsOfType<KtThrowExpression>().isNotEmpty() ||
        // A bare `return` or a return of anything but `true`.
        collectDescendantsOfType<KtReturnExpression> { !it.returnsTrue() }.isNotEmpty() ||
        collectDescendantsOfType<KtCallExpression> { it.calleeName in failClosedCalls }
            .isNotEmpty() ||
        collectDescendantsOfType<KtBinaryExpression> { it.assignsStatus() }.isNotEmpty()

private fun KtReturnExpression.returnsTrue(): Boolean =
    (returnedExpression as? KtConstantExpression)?.text == "true"

private fun KtBinaryExpression.assignsStatus(): Boolean =
    operationToken == KtTokens.EQ && (left as? KtQualifiedExpression)?.selectorName == "status"
