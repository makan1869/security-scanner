package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingLambdaCall
import nl.makan1869.securityscanner.psi.enclosingLambdaCallName
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.isCallableReferenceTo
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports code that turns off the default response headers of Spring Security. The code can turn
 * off all of them (`headers`). It can also turn off an individual protection: `frameOptions`
 * (clickjacking), `contentTypeOptions` (MIME sniffing), `httpStrictTransportSecurity` (HTTPS
 * downgrade) and `cacheControl` (caching of sensitive responses). The rule does not report a
 * relaxed header, for example `frameOptions { it.sameOrigin() }`.
 *
 * Noncompliant:
 * ```kotlin
 * http.headers().disable()
 * http.headers { it.disable() }
 * http.headers(AbstractHttpConfigurer::disable)
 * http { headers { frameOptions { disable() } } }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.headers { it.frameOptions { f -> f.sameOrigin() } }
 * ```
 */
class SecurityHeadersDisabled(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Do not turn off the default response headers of Spring Security.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val header =
        when (val name = expression.calleeName) {
          DISABLE -> disabledByDisableCall(expression)
          in HEADERS ->
              HEADERS[name].takeIf {
                expression.argumentExpressions.any { it.isCallableReferenceTo(DISABLE) }
              }
          else -> null
        }
    if (header != null) report(expression, message(header))
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.isDisableAssignment()) {
      HEADERS[expression.enclosingLambdaCall?.calleeName]?.let { report(expression, message(it)) }
    }
  }

  private fun KtBinaryExpression.isDisableAssignment(): Boolean {
    val target = left as? KtNameReferenceExpression
    return operationToken == KtTokens.EQ &&
        target?.getReferencedName() == DISABLE &&
        right?.isBooleanLiteral(true) == true
  }

  private fun disabledByDisableCall(call: KtCallExpression): String? {
    val receiver = call.receiverExpression
    val owner =
        if (receiver == null || receiver is KtNameReferenceExpression) {
          call.enclosingLambdaCallName
        } else {
          call.receiverName
        }
    return HEADERS[owner]
  }

  private fun message(header: String) =
      "$header disabled. This removes a default browser protection. " +
          "Keep it on. Alternatively, relax it (for example frameOptions { it.sameOrigin() })."

  private companion object {
    const val DISABLE = "disable"
    val HEADERS: Map<String, String> =
        mapOf(
            "headers" to "Spring Security's default response headers are",
            "frameOptions" to "X-Frame-Options (clickjacking protection) is",
            "contentTypeOptions" to "X-Content-Type-Options (MIME sniffing protection) is",
            "httpStrictTransportSecurity" to "Strict-Transport-Security (HSTS) is",
            "cacheControl" to "Cache-Control (no-cache for secured responses) is",
        )
  }
}
