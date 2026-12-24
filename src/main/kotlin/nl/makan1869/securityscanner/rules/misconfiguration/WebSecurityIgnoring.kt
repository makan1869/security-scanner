package nl.makan1869.securityscanner.rules.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.receiverExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports `WebSecurity.ignoring()`. Requests matched by it bypass the entire security filter chain:
 * no authentication, no security headers, no CSRF protection and no firewall. Permit such requests
 * in the filter chain with `permitAll()` instead.
 *
 * Noncompliant:
 * ```kotlin
 * fun webSecurityCustomizer() = WebSecurityCustomizer { web ->
 *   web.ignoring().requestMatchers("/public")
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.authorizeHttpRequests { it.requestMatchers("/public").permitAll() }
 * ```
 */
class WebSecurityIgnoring(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "WebSecurity.ignoring() should not be used to skip the security filter chain.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (
        expression.calleeName == "ignoring" &&
            expression.valueArguments.isEmpty() &&
            isWebSecurityReceiver(expression)
    ) {
      report(
          expression,
          "WebSecurity.ignoring() bypasses the whole security filter chain (no security " +
              "headers, no CSRF protection); use permitAll() in the filter chain instead.",
      )
    }
  }

  private fun isWebSecurityReceiver(call: KtCallExpression): Boolean {
    val receiver = call.receiverExpression as? KtNameReferenceExpression ?: return false
    return receiver.getReferencedName() in WEB_SECURITY_NAMES ||
        isInsideWebSecurityCustomizer(call) ||
        isDeclaredAsWebSecurity(receiver)
  }

  private fun isInsideWebSecurityCustomizer(call: KtCallExpression): Boolean =
      call.parents.any { (it as? KtCallExpression)?.calleeName == "WebSecurityCustomizer" }

  private fun isDeclaredAsWebSecurity(receiver: KtNameReferenceExpression): Boolean =
      receiver.containingKtFile.collectDescendantsOfType<KtParameter>().any {
        it.name == receiver.getReferencedName() && it.typeReference?.text == "WebSecurity"
      }

  private companion object {
    val WEB_SECURITY_NAMES: Set<String> = setOf("web", "webSecurity")
  }
}
