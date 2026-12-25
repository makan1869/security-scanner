package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction

/**
 * Reports a view name that the code builds from user input in a `@Controller` handler. Spring
 * resolves the returned string as a view name. Thymeleaf evaluates `__${...}__` preprocessing
 * expressions inside a view name. An attacker can use this to run code on the server. Return fixed
 * view names. Choose the view name with a `when` expression or a map. See the OWASP Server Side
 * Template Injection Prevention Cheat Sheet.
 *
 * The rule examines handlers in a `@Controller` class. The class is not `@RestController`, and the
 * handler has no `@ResponseBody`. The rule reports a handler that returns a request parameter, path
 * variable, header, cookie or model attribute, or a string that contains one. It also reports
 * `ModelAndView(..)`, `setViewName(..)`, `viewName = ..` and `Rendering.view(..)` with such a
 * value. The rule skips values that start with `redirect:` or `forward:`, because `OpenRedirect`
 * reports them. The rule skips a parameter that an `if`, `when`, `require` or `check` examines.
 *
 * Noncompliant:
 * ```kotlin
 * @Controller
 * class PageController {
 *   @GetMapping("/page")
 *   fun page(@RequestParam name: String): String = "pages/" + name
 *
 *   @GetMapping("/doc")
 *   fun doc(@RequestParam name: String) = ModelAndView(name)
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @Controller
 * class PageController {
 *   @GetMapping("/page")
 *   fun page(@RequestParam name: String): String =
 *       when (name) {
 *         "home" -> "pages/home"
 *         else -> "pages/error"
 *       }
 * }
 * ```
 */
class ViewNameInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build view names from user input.",
    ) {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.isViewHandler() || !function.returnsString()) return
    function
        .returnedExpressions()
        .filter { it.isUserControlledView(function) }
        .forEach {
          reportView(it)
        }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val function = expression.enclosingViewHandler() ?: return
    val value =
        when {
          expression.calleeName == "ModelAndView" -> expression.argument(0, "viewName")
          expression.calleeName == "setViewName" -> expression.argument(0)
          expression.calleeName == "view" && expression.receiverName == "Rendering" ->
              expression.argument(0)
          else -> null
        }
    if (value != null && value.isUserControlledView(function)) reportView(value)
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val target = expression.left
    val name =
        (target as? KtNameReferenceExpression)?.getReferencedName()
            ?: (target as? KtDotQualifiedExpression)?.selectorName
    val value = expression.right
    val function = expression.enclosingViewHandler()
    if (expression.operationToken != KtTokens.EQ || name != "viewName") return
    if (value != null && function != null && value.isUserControlledView(function)) {
      reportView(value)
    }
  }

  private fun KtNamedFunction.returnsString(): Boolean =
      typeReference?.text?.trimEnd('?').let { it == null || it == "String" }

  private fun reportView(element: KtExpression) {
    report(
        element,
        "The view name comes from user input. Template engines such as Thymeleaf can run " +
            "expressions in a view name. Return a fixed view name. " +
            "Alternatively, choose one from an " +
            "allow-list.",
    )
  }
}
