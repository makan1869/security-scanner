package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

private val CATCH_ALL_SELECTORS = setOf("anyRequest", "anyExchange")
private val PATH_MATCHERS =
    setOf("requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers", "pathMatchers")
private val CATCH_ALL_PATTERNS = setOf("/**", "**")
private const val PERMIT_ALL = "permitAll"
private const val DSL_RULE_ARGUMENTS_WITH_METHOD = 3
private val MUTATING_METHODS = setOf("POST", "PUT", "PATCH", "DELETE")

/**
 * Reports authorization rules (`anyRequest()` or a match-everything path pattern) that grant
 * everybody access to every request. A catch-all `permitAll()` makes all endpoints public,
 * including endpoints that you add later. Permit only specific public paths. Require authentication
 * for the rest. See the OWASP Authorization Cheat Sheet.
 *
 * The rule also reports a catch-all path that is limited to a state-changing method. An example is
 * `requestMatchers(HttpMethod.POST, ALL_PATHS).permitAll()`. Here `ALL_PATHS` is the pattern that
 * matches every path. A matcher with only a method, such as `requestMatchers(HttpMethod.POST)`,
 * matches every path. The rule does not report catch-alls for GET, HEAD and OPTIONS. OPTIONS is the
 * CORS preflight request.
 *
 * Noncompliant:
 * ```kotlin
 * http.authorizeHttpRequests { it.anyRequest().permitAll() }
 * http.authorizeHttpRequests { it.requestMatchers(CATCH_ALL).permitAll() }
 * http { authorizeHttpRequests { authorize(anyRequest, permitAll) } }
 * http.authorizeExchange { it.anyExchange().permitAll() }
 * http.authorizeHttpRequests { it.requestMatchers(HttpMethod.POST).permitAll() }
 * http { authorizeHttpRequests { authorize(HttpMethod.DELETE, CATCH_ALL, permitAll) } }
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
        "Do not let authorization permit all requests.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val permitsEverything =
        when (expression.calleeName) {
          PERMIT_ALL ->
              expression.chainedOnCall().let { it.isCatchAll() || it.isMutatingCatchAll() }
          "authorize" -> expression.isCatchAllDslRule() || expression.isMutatingCatchAllDslRule()
          else -> false
        }
    if (permitsEverything) {
      report(
          expression,
          "The configuration permits requests without authentication for every path. " +
              "Permit only specific " +
              "paths. Require authentication for anyRequest().",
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
        (arguments[1] as? KtNameReferenceExpression)?.getReferencedName() == PERMIT_ALL
  }

  private fun KtCallExpression.isMutatingCatchAllDslRule(): Boolean {
    val arguments = argumentExpressions
    return arguments.size == DSL_RULE_ARGUMENTS_WITH_METHOD &&
        arguments[0].isMutatingMethod() &&
        arguments[1].constantStringValue() in CATCH_ALL_PATTERNS &&
        (arguments[2] as? KtNameReferenceExpression)?.getReferencedName() == PERMIT_ALL
  }

  private fun KtExpression?.isMutatingCatchAll(): Boolean {
    val call = this as? KtCallExpression
    val arguments = call?.argumentExpressions.orEmpty()
    val paths = arguments.drop(1)
    return call?.calleeName in PATH_MATCHERS &&
        arguments.firstOrNull()?.isMutatingMethod() == true &&
        paths.all { it.constantStringValue() != null } &&
        (paths.isEmpty() || paths.any { it.constantStringValue() in CATCH_ALL_PATTERNS })
  }

  private fun KtExpression.isMutatingMethod(): Boolean {
    val expression = unwrapParentheses()
    return expression is KtDotQualifiedExpression &&
        expression.receiverExpression.text.endsWith("HttpMethod") &&
        expression.selectorExpression?.text in MUTATING_METHODS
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
