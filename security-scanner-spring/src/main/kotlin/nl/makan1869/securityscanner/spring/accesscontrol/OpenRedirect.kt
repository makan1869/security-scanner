package nl.makan1869.securityscanner.spring.accesscontrol

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

private val REDIRECT_CALLS = setOf("RedirectView", "sendRedirect", "location", "setLocation")
private val HEADER_CALLS = setOf("header", "set", "add", "setHeader", "addHeader")

/**
 * Reports redirects and forwards inside a Spring request handler whose target comes from user
 * input. Attackers use such links to send victims to a malicious site from a trusted domain, or to
 * reach internal resources. Redirect only to relative paths that you build yourself. Alternatively,
 * validate the target against an allow-list. See the OWASP Unvalidated Redirects and Forwards Cheat
 * Sheet.
 *
 * The rule reports these items:
 * - The `redirect:` and `forward:` view prefixes (also in `ModelAndView`).
 * - `RedirectView`, `sendRedirect` and the `Location` header.
 * - `getRequestDispatcher(..)`, when the code calls `forward` or `include` on the result.
 *
 * The rule does not report user input that only fills the variables of a URI template with a fixed
 * host. An example is `UriComponentsBuilder.fromUriString(base).buildAndExpand(id)`. The template
 * must not be user input. If it is a literal, its host must not contain a template variable. No
 * call between the template and the expansion may change the host, for example `host(..)`. This
 * also applies to a local value and to a `redirect:` string that contain the expansion.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/login")
 * fun login(@RequestParam next: String) = "redirect:" + next
 *
 * @GetMapping("/go")
 * fun go(@RequestParam url: String, response: HttpServletResponse) = response.sendRedirect(url)
 *
 * @GetMapping("/page")
 * fun page(@RequestParam p: String) = ModelAndView("forward:" + p)
 *
 * @GetMapping("/inc")
 * fun inc(@RequestParam p: String, r: HttpServletRequest, s: HttpServletResponse) =
 *     r.getRequestDispatcher(p).forward(r, s)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/login")
 * fun login() = "redirect:/home"
 *
 * @GetMapping("/covers/{id}")
 * fun cover(@PathVariable id: String) =
 *     ResponseEntity.status(HttpStatus.FOUND)
 *         .location(
 *             UriComponentsBuilder.fromUriString("https://cdn.example.com/{id}.jpg")
 *                 .buildAndExpand(id)
 *                 .toUri(),
 *         )
 *         .build<Unit>()
 * ```
 */
class OpenRedirect(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Do not take redirect targets from user input.") {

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
          if (expression.redirectInput()?.isTainted(expression) == true) {
            reportRedirect(expression)
          }
      expression.operationToken == KtTokens.EQ -> checkLocationAssignment(expression)
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val userInput = expression.redirectInput() ?: return
    val tainted =
        when (expression.calleeName) {
          in REDIRECT_CALLS -> expression.argument(0)?.let { userInput.isTainted(it) } == true
          "getRequestDispatcher" ->
              expression.argument(0)?.let { userInput.isTainted(it) } == true &&
                  expression.isDispatched()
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
      redirectInput()?.isTainted(value) == true

  private fun KtStringTemplateExpression.isTaintedRedirectPrefix(): Boolean =
      entries.firstOrNull()?.text?.startsWithPrefix() == true &&
          redirectInput()?.isTainted(this) == true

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
        ?.startsWithPrefix() == true
  }

  private fun KtStringTemplateExpression.isPartOfRedirectConcat(): Boolean {
    var current: KtExpression = this
    while ((current.parent as? KtBinaryExpression)?.isPlus() == true) {
      current = current.parent as KtExpression
    }
    return current !== this && (current as KtBinaryExpression).startsWithRedirectPrefix()
  }

  private fun KtBinaryExpression.isPlus(): Boolean = operationToken == KtTokens.PLUS

  private fun reportRedirect(element: KtExpression) {
    report(
        element,
        "The redirect or forward target comes from user input (open redirect). Use a fixed " +
            "relative path. Alternatively, validate the target against an allow-list.",
    )
  }
}

private fun PsiElement.redirectInput(): UserInput? =
    handlerUserInput(ignoresFixedHostExpansion = true)
