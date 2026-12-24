package nl.makan1869.securityscanner.core.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.enclosingFunction
import nl.makan1869.securityscanner.psi.importsFrom
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.isAncestor

/**
 * Reports servlet `Cookie`s (`jakarta.servlet.http` or `javax.servlet.http`) that the code
 * explicitly creates without the `Secure` or `HttpOnly` attribute. The rule reports `isSecure =
 * false`, `secure = false`, `setSecure(false)`, `isHttpOnly = false`, `httpOnly = false` and
 * `setHttpOnly(false)`. `HttpOnly` protects against theft by script. `Secure` keeps the cookie off
 * plain HTTP. The `InsecureCookie` rule of the Spring rule set covers the `ResponseCookie` builder
 * of Spring and Spring Session.
 *
 * Noncompliant:
 * ```kotlin
 * val cookie = Cookie("session", id)
 * cookie.isSecure = false
 * cookie.setHttpOnly(false)
 * cookie.setAttribute("SameSite", "None")
 * ```
 *
 * Compliant:
 * ```kotlin
 * cookie.isSecure = true
 * cookie.isHttpOnly = true
 * ```
 */
class InsecureCookie(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Create cookies with the Secure and HttpOnly attributes.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName == "addCookie") checkAddedCookie(expression)
    if (isSameSiteNone(expression) && !setsTrue(expression, SECURE)) {
      report(
          expression,
          "SameSite=None needs the Secure attribute. Set Secure to true on this cookie.",
      )
    }
    val attribute = expression.calleeName?.let { SETTERS[it] }
    val argument = expression.argumentExpressions.singleOrNull()
    if (attribute != null && argument?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name =
        when (val left = expression.left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        }
    val attribute = name?.let { PROPERTIES[it] }
    if (attribute != null && expression.right?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  private fun isSameSiteNone(call: KtCallExpression): Boolean =
      call.calleeName == "setAttribute" &&
          call.argument(0)?.constantStringValue().equals("SameSite", ignoreCase = true) &&
          call.argument(1)?.constantStringValue().equals("None", ignoreCase = true)

  private fun setsTrue(call: KtCallExpression, attribute: String): Boolean {
    val receiver = call.receiverName
    val scope: KtElement = call.enclosingFunction ?: call.containingKtFile
    return attributeSettings(scope, attribute).any {
      it.value.isBooleanLiteral(true) &&
          (receiver == null || it.target == null || it.target == receiver)
    }
  }

  private fun checkAddedCookie(call: KtCallExpression) {
    val variable = (call.argument(0) as? KtNameReferenceExpression)?.getReferencedName()
    val function = call.enclosingFunction
    val imported = call.containingKtFile.importsFrom("jakarta.servlet.http", "javax.servlet.http")
    if (variable == null || function == null || !imported) return
    val declaration =
        function.collectDescendantsOfType<KtProperty> { it.name == variable }.firstOrNull()
    val creation = declaration?.initializer?.let(::cookieCreation)
    val nameLiteral = creation?.argument(0, "name")?.constantStringValue()
    if (declaration == null || nameLiteral == null || !SESSION_COOKIE_NAME.matches(nameLiteral)) {
      return
    }
    val missing =
        listOf(SECURE, HTTP_ONLY).filter { attribute ->
          attributeSettings(function, attribute).none {
            it.target == variable ||
                it.target == null && declaration.initializer?.isAncestor(it.element) == true
          }
        }
    if (missing.isNotEmpty()) {
      report(
          call,
          "The code adds this session-like cookie without " +
              missing.joinToString(" and ") +
              ". Set these attributes to true.",
      )
    }
  }

  private fun message(attribute: String) =
      "Cookie without the $attribute attribute. Set $attribute to true."

  /** An assignment or setter call for a cookie attribute. [target] is `null` when unqualified. */
  private class Setting(val target: String?, val element: KtElement, val value: KtExpression)

  private fun attributeSettings(scope: KtElement, attribute: String): List<Setting> {
    val calls =
        scope.collectDescendantsOfType<KtCallExpression>().mapNotNull { call ->
          val value = call.argumentExpressions.singleOrNull()
          if (value != null && SETTERS[call.calleeName] == attribute) {
            Setting(call.receiverName, call, value)
          } else {
            null
          }
        }
    val assignments =
        scope.collectDescendantsOfType<KtBinaryExpression>().mapNotNull { assignment ->
          val right = assignment.right
          val left = assignment.left
          val name = assignmentName(left)
          if (
              assignment.operationToken == KtTokens.EQ &&
                  right != null &&
                  PROPERTIES[name] == attribute
          ) {
            Setting(
                ((left as? KtDotQualifiedExpression)?.receiverExpression
                        as? KtNameReferenceExpression)
                    ?.getReferencedName(),
                assignment,
                right,
            )
          } else {
            null
          }
        }
    return calls + assignments
  }

  private fun assignmentName(left: KtExpression?): String? =
      when (left) {
        is KtNameReferenceExpression -> left.getReferencedName()
        is KtDotQualifiedExpression -> left.selectorName
        else -> null
      }

  private fun cookieCreation(initializer: KtExpression): KtCallExpression? {
    var current: KtExpression = initializer
    while (current is KtDotQualifiedExpression) current = current.receiverExpression
    return (current as? KtCallExpression)?.takeIf { it.calleeName == "Cookie" }
  }

  private companion object {
    val SESSION_COOKIE_NAME = Regex("(?i).*(sess|sid|auth|token|jwt|remember).*")
    const val SECURE = "Secure"
    const val HTTP_ONLY = "HttpOnly"
    val SETTERS: Map<String, String> = mapOf("setSecure" to SECURE, "setHttpOnly" to HTTP_ONLY)
    val PROPERTIES: Map<String, String> =
        mapOf(
            "isSecure" to SECURE,
            "secure" to SECURE,
            "isHttpOnly" to HTTP_ONLY,
            "httpOnly" to HTTP_ONLY,
        )
  }
}
