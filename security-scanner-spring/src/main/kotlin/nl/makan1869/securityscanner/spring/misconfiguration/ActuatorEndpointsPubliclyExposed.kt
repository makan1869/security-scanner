package nl.makan1869.securityscanner.spring.misconfiguration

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
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * Reports code that permits every Spring Boot Actuator endpoint without authentication. That is
 * `EndpointRequest.toAnyEndpoint()` or the actuator wildcard path combined with `permitAll()`.
 * Endpoints such as `env`, `heapdump` or `beans` leak configuration and secrets. Permit only
 * specific endpoints such as health.
 *
 * Noncompliant:
 * ```kotlin
 * http.authorizeHttpRequests { it.requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll() }
 * http.authorizeHttpRequests { it.requestMatchers("/actuator/" + "**").permitAll() }
 * http { authorizeHttpRequests { authorize(EndpointRequest.toAnyEndpoint(), permitAll) } }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.authorizeHttpRequests {
 *   it.requestMatchers(EndpointRequest.to(HealthEndpoint::class.java)).permitAll()
 *   it.requestMatchers("/actuator/health").permitAll()
 * }
 * ```
 */
class ActuatorEndpointsPubliclyExposed(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Do not make Actuator endpoints publicly accessible.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val exposes =
        when (expression.calleeName) {
          "permitAll" -> expression.valueArguments.isEmpty() && permitsAnyEndpoint(expression)
          "authorize" -> isAuthorizeActuatorPermitAll(expression)
          else -> false
        }
    if (exposes) {
      report(
          expression,
          "The configuration permits all Actuator endpoints without authentication. " +
              "Permit only specific ones (for example health). Require a role for the rest.",
      )
    }
  }

  private fun isAuthorizeActuatorPermitAll(call: KtCallExpression): Boolean {
    val arguments = call.argumentExpressions
    return arguments.size >= 2 &&
        (arguments.last().unwrapParentheses() as? KtNameReferenceExpression)?.getReferencedName() ==
            "permitAll" &&
        arguments.dropLast(1).any { it.isActuatorMatcher() }
  }

  private fun permitsAnyEndpoint(permitAll: KtCallExpression): Boolean {
    val decisive =
        receiverChainCallsNearestFirst(permitAll).firstOrNull {
          it.calleeName == TO_ANY_ENDPOINT || it.calleeName in MATCHER_CALLS
        }
    return decisive != null &&
        (decisive.calleeName == TO_ANY_ENDPOINT ||
            decisive.argumentExpressions.any { it.isActuatorMatcher() })
  }

  private fun receiverChainCallsNearestFirst(call: KtCallExpression): Sequence<KtCallExpression> =
      generateSequence(call.receiverExpression) {
            (it as? KtDotQualifiedExpression)?.receiverExpression
          }
          .mapNotNull {
            when (it) {
              is KtDotQualifiedExpression -> it.selectorExpression as? KtCallExpression
              is KtCallExpression -> it
              else -> null
            }
          }

  private fun KtExpression.isActuatorMatcher(): Boolean {
    val value = constantStringValue()
    return if (value != null) {
      ACTUATOR_PATTERN.matches(value)
    } else {
      (this as? KtCallExpression)?.calleeName == TO_ANY_ENDPOINT ||
          collectDescendantsOfType<KtCallExpression> { it.calleeName == TO_ANY_ENDPOINT }
              .isNotEmpty()
    }
  }

  private companion object {
    const val TO_ANY_ENDPOINT = "toAnyEndpoint"
    val MATCHER_CALLS: Set<String> =
        setOf("requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers", "securityMatcher")
    val ACTUATOR_PATTERN = Regex("""/actuator(/\*{1,2})?""")
  }
}
