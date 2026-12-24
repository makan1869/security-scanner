package nl.makan1869.securityscanner.rules.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argument
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.selectorName
import nl.makan1869.securityscanner.internal.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

private const val REDIRECT_PREFIX = "redirect:"
private val REDIRECT_CALLS = setOf("RedirectView", "sendRedirect", "location", "setLocation")
private val HEADER_CALLS = setOf("header", "set", "add", "setHeader", "addHeader")

/**
 * Reports redirects inside a Spring request handler whose target comes from user input. Attackers
 * use such links to send victims to a malicious site from a trusted domain. Redirect only to
 * relative paths you build yourself, or validate the target against an allow-list.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/login")
 * fun login(@RequestParam next: String) = "redirect:" + next
 *
 * @GetMapping("/go")
 * fun go(@RequestParam url: String, response: HttpServletResponse) = response.sendRedirect(url)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/login")
 * fun login() = "redirect:/home"
 * ```
 */
class OpenRedirect(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Redirect targets should not come from user input.") {

  override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
    super.visitStringTemplateExpression(expression)
    if (expression.isTaintedRedirectPrefix() && !expression.isPartOfRedirectConcat()) {
      reportRedirect(expression)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    when {
      expression.operationToken == KtTokens.PLUS && expression.startsWithRedirectPrefix() ->
          if (expression.handlerUserInput()?.isTainted(expression) == true) {
            reportRedirect(expression)
          }
      expression.operationToken == KtTokens.EQ -> checkLocationAssignment(expression)
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val userInput = expression.handlerUserInput() ?: return
    val tainted =
        when (expression.calleeName) {
          in REDIRECT_CALLS -> expression.argument(0)?.let { userInput.isTainted(it) } == true
          in HEADER_CALLS ->
              expression.argument(0)?.isLocationHeader() == true &&
                  expression.argument(1)?.let { userInput.isTainted(it) } == true
          else -> false
        }
    if (tainted) reportRedirect(expression)
  }

  private fun checkLocationAssignment(expression: KtBinaryExpression) {
    val target = expression.left
    val name =
        (target as? KtNameReferenceExpression)?.getReferencedName()
            ?: (target as? KtDotQualifiedExpression)?.selectorName
    val value = expression.right
    if (name == "location" && value != null && expression.isTainted(value)) {
      reportRedirect(expression)
    }
  }

  private fun KtExpression.isTainted(value: KtExpression): Boolean =
      handlerUserInput()?.isTainted(value) == true

  private fun KtStringTemplateExpression.isTaintedRedirectPrefix(): Boolean =
      entries.firstOrNull()?.text?.startsWith(REDIRECT_PREFIX) == true &&
          handlerUserInput()?.isTainted(this) == true

  private fun KtBinaryExpression.startsWithRedirectPrefix(): Boolean {
    if (parent is KtBinaryExpression && (parent as KtBinaryExpression).isPlus()) return false
    var leftmost: KtExpression? = this
    while (leftmost is KtBinaryExpression && leftmost.isPlus()) {
      leftmost = leftmost.left?.unwrapParentheses()
    }
    return (leftmost as? KtStringTemplateExpression)
        ?.entries
        ?.firstOrNull()
        ?.text
        ?.startsWith(
            REDIRECT_PREFIX,
        ) == true
  }

  private fun KtStringTemplateExpression.isPartOfRedirectConcat(): Boolean {
    var current: KtExpression = this
    while ((current.parent as? KtBinaryExpression)?.isPlus() == true) {
      current = current.parent as KtExpression
    }
    return current !== this && (current as KtBinaryExpression).startsWithRedirectPrefix()
  }

  private fun KtBinaryExpression.isPlus(): Boolean = operationToken == KtTokens.PLUS

  private fun KtExpression.isLocationHeader(): Boolean {
    val expression = unwrapParentheses()
    val name =
        (expression as? KtNameReferenceExpression)?.getReferencedName()
            ?: (expression as? KtDotQualifiedExpression)?.selectorName
            ?: (expression as? KtStringTemplateExpression)?.entries?.joinToString("") { it.text }
    return name.equals("Location", ignoreCase = true)
  }

  private fun reportRedirect(element: KtExpression) {
    report(
        element,
        "Redirect target is taken from user input (open redirect); redirect to a fixed relative " +
            "path or validate the target against an allow-list.",
    )
  }
}
