package nl.makan1869.securityscanner.rules.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argumentExpressions
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.constantStringValue
import nl.makan1869.securityscanner.internal.receiverExpression
import nl.makan1869.securityscanner.internal.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

private val CATCH_ALL_SELECTORS = setOf("anyRequest", "anyExchange")
private val PATH_MATCHERS =
    setOf("requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers", "pathMatchers")
private val CATCH_ALL_PATTERNS = setOf("/**", "**")

/**
 * Reports authorization rules (`anyRequest()` or a match-everything path pattern) that grant
 * everybody access to every request. A catch-all `permitAll()` makes all endpoints public,
 * including ones added later; permit only specific public paths and require authentication for the
 * rest.
 *
 * Noncompliant:
 * ```kotlin
 * http.authorizeHttpRequests { it.anyRequest().permitAll() }
 * http.authorizeHttpRequests { it.requestMatchers(CATCH_ALL).permitAll() }
 * http { authorizeHttpRequests { authorize(anyRequest, permitAll) } }
 * http.authorizeExchange { it.anyExchange().permitAll() }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.authorizeHttpRequests {
 *   it.requestMatchers("/public").permitAll().anyRequest().authenticated()
 * }
 * ```
 */
class PermitAllOnAnyRequest(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Authorization should not permit all requests.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val permitsEverything =
        when (expression.calleeName) {
          "permitAll" -> expression.chainedOnCall().isCatchAll()
          "authorize" -> expression.isCatchAllDslRule()
          else -> false
        }
    if (permitsEverything) {
      report(
          expression,
          "All requests are permitted without authentication; permit only specific paths and " +
              "require authentication for anyRequest().",
      )
    }
  }

  private fun KtCallExpression.chainedOnCall(): KtExpression? {
    val receiver = receiverExpression?.unwrapParentheses()
    return if (receiver is KtDotQualifiedExpression) receiver.selectorExpression else receiver
  }

  private fun KtCallExpression.isCatchAllDslRule(): Boolean {
    val arguments = argumentExpressions
    return arguments.size == 2 &&
        arguments[0].unwrapParentheses().isCatchAll() &&
        (arguments[1] as? KtNameReferenceExpression)?.getReferencedName() == "permitAll"
  }

  private fun KtExpression?.isCatchAll(): Boolean =
      when (this) {
        is KtNameReferenceExpression -> getReferencedName() in CATCH_ALL_SELECTORS
        is KtCallExpression ->
            calleeName in CATCH_ALL_SELECTORS ||
                calleeName in PATH_MATCHERS && argumentExpressions.isCatchAllPatterns()
        else -> this?.constantStringValue() in CATCH_ALL_PATTERNS
      }

  private fun List<KtExpression>.isCatchAllPatterns(): Boolean =
      isNotEmpty() &&
          all { it.constantStringValue() != null } &&
          any { it.constantStringValue() in CATCH_ALL_PATTERNS }
}
