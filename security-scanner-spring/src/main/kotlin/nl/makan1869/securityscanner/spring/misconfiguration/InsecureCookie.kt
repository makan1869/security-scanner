package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports Spring cookies that lack the `Secure` or `HttpOnly` attribute.
 *
 * The rule reports an explicit `.secure(false)` or `.httpOnly(false)` on a `ResponseCookie`
 * builder. It reports `setUseSecureCookie(false)`, `useSecureCookie = false`,
 * `setUseHttpOnlyCookie(false)` and `useHttpOnlyCookie = false` on `DefaultCookieSerializer` of
 * Spring Session.
 *
 * The rule also reports a `ResponseCookie.from(..)` chain with `sameSite("None")` and without
 * `secure(true)`. Browsers reject such a cookie. It reports a `DefaultCookieSerializer` that sets
 * `SameSite=None` in a function that does not enable `useSecureCookie`.
 *
 * `ResponseCookie` sets neither attribute by default. The rule reports a chain when two conditions
 * are true. The literal cookie name contains `sess`, `sid`, `auth`, `token`, `jwt` or `remember`.
 * The chain sets neither `secure(true)` nor `httpOnly(true)`. It reports each missing attribute
 * once for each chain. See the OWASP Session Management Cheat Sheet.
 *
 * The rule does not report `CookieCsrfTokenRepository.withHttpOnlyFalse()`. The `InsecureCookie`
 * rule of the core rule set covers servlet `Cookie` setters.
 *
 * Noncompliant:
 * ```kotlin
 * ResponseCookie.from("session", id).secure(false).build()
 * ResponseCookie.from("session", id).httpOnly(false).build()
 * ResponseCookie.from("other", id).sameSite("None").build()
 * ResponseCookie.from("auth_token", token).path("/").build()
 * serializer.setUseSecureCookie(false)
 * serializer.useHttpOnlyCookie = false
 * ```
 *
 * Compliant:
 * ```kotlin
 * ResponseCookie.from("session", id).secure(true).httpOnly(true).build()
 * ResponseCookie.from("other", id).sameSite("None").secure(true).build()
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
    checkSerializerSameSite(expression)
    val attribute = expression.calleeName?.let { CALLS[it] }
    val argument = expression.argumentExpressions.singleOrNull()
    if (attribute != null && argument?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name = CookieSupport.assignedName(expression)
    val attribute = name?.let { PROPERTIES[it] }
    if (attribute != null && expression.right?.isBooleanLiteral(false) == true) {
      report(expression, message(attribute))
    }
    val right = expression.right
    if (name == "sameSite" && right?.constantStringValue().equals("None", ignoreCase = true)) {
      reportSameSiteNone(expression)
    }
  }

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val parent = expression.parent
    val isInnerPart = parent is KtDotQualifiedExpression && parent.receiverExpression === expression
    if (!isInnerPart) checkResponseCookieChain(expression)
  }

  private fun checkResponseCookieChain(chain: KtDotQualifiedExpression) {
    val cookie = CookieSupport.responseCookieCalls(chain) ?: return
    val calls = cookie.calls
    if (calls.none { it.calleeName == "build" }) return
    val secure = CookieSupport.AttributeState.create(calls, "secure")
    val httpOnly = CookieSupport.AttributeState.create(calls, "httpOnly")
    val name = cookie.from.argument(0, "name")?.constantStringValue()
    val sensitiveName = name != null && SENSITIVE_NAME.matches(name)
    if (!secure.enabled && !httpOnly.enabled && sensitiveName) {
      if (secure.absent) report(chain, message(SECURE))
      if (httpOnly.absent) report(chain, message(HTTP_ONLY))
    } else if (CookieSupport.usesSameSiteNone(calls) && !secure.enabled && secure.absent) {
      report(chain, "Cookie with SameSite=None must have the Secure attribute. Add secure(true).")
    }
  }

  private fun checkSerializerSameSite(call: KtCallExpression) {
    val value = call.argumentExpressions.singleOrNull()
    if (
        call.calleeName == "setSameSite" &&
            value?.constantStringValue().equals("None", ignoreCase = true)
    ) {
      reportSameSiteNone(call)
    }
  }

  private fun reportSameSiteNone(element: KtExpression) {
    val scope = element.getParentOfType<KtNamedFunction>(strict = true) ?: element.containingKtFile
    val relevant = CookieSupport.mentionsSerializer(scope, element)
    if (!relevant || CookieSupport.enablesSecureCookie(scope)) {
      return
    }
    report(
        element,
        "Cookie serializer with SameSite=None must use secure cookies. " +
            "Set useSecureCookie to true.",
    )
  }

  private fun message(attribute: String) =
      "Cookie without the $attribute attribute. Set $attribute to true."

  private companion object {
    val SENSITIVE_NAME = Regex("(?i).*(sess|sid|auth|token|jwt|remember).*")
    const val SECURE = "Secure"
    const val HTTP_ONLY = "HttpOnly"
    val CALLS: Map<String, String> =
        mapOf(
            "secure" to SECURE,
            "setUseSecureCookie" to SECURE,
            "httpOnly" to HTTP_ONLY,
            "setUseHttpOnlyCookie" to HTTP_ONLY,
        )
    val PROPERTIES: Map<String, String> =
        mapOf("useSecureCookie" to SECURE, "useHttpOnlyCookie" to HTTP_ONLY)
  }

  private object CookieSupport {
    const val RESPONSE_COOKIE = "ResponseCookie"
    const val SERIALIZER = "DefaultCookieSerializer"

    /** The `from(..)` call and the following calls of a `ResponseCookie` builder chain. */
    class CookieChain(val from: KtCallExpression, val calls: List<KtCallExpression>)

    fun responseCookieCalls(chain: KtDotQualifiedExpression): CookieChain? {
      val parts = mutableListOf<KtExpression>()
      var current: KtExpression = chain
      while (current is KtDotQualifiedExpression) {
        current.selectorExpression?.let { parts.add(it) }
        current = current.receiverExpression
      }
      parts.add(current)
      parts.reverse()
      val start =
          parts.indices.firstOrNull { index ->
            (parts[index] as? KtNameReferenceExpression)?.getReferencedName() == RESPONSE_COOKIE &&
                (parts.getOrNull(index + 1) as? KtCallExpression)?.calleeName == "from"
          } ?: return null
      val from = parts[start + 1] as KtCallExpression
      return CookieChain(from, parts.drop(start + 2).filterIsInstance<KtCallExpression>())
    }

    fun usesSameSiteNone(calls: List<KtCallExpression>): Boolean = calls.any { call ->
      call.calleeName == "sameSite" &&
          call.argumentExpressions.singleOrNull()?.constantStringValue()?.isNoneValue() == true
    }

    fun mentionsSerializer(scope: KtElement, element: KtExpression): Boolean =
        element.containingKtFile.importDirectives.any {
          it.importedFqName?.shortName()?.asString() == SERIALIZER
        } ||
            scope
                .collectDescendantsOfType<KtNameReferenceExpression> {
                  it.getReferencedName() == SERIALIZER
                }
                .isNotEmpty() ||
            scope
                .collectDescendantsOfType<KtCallExpression> { it.calleeName == SERIALIZER }
                .isNotEmpty()

    fun enablesSecureCookie(scope: KtElement): Boolean {
      val calls =
          scope.collectDescendantsOfType<KtCallExpression> {
            it.calleeName == "setUseSecureCookie" &&
                it.argumentExpressions.singleOrNull()?.isBooleanLiteral(false) != true
          }
      val assignments =
          scope.collectDescendantsOfType<KtBinaryExpression> {
            it.operationToken == KtTokens.EQ &&
                assignedName(it) == "useSecureCookie" &&
                it.right?.isBooleanLiteral(false) != true
          }
      return calls.isNotEmpty() || assignments.isNotEmpty()
    }

    fun String.isNoneValue() = equals("None", ignoreCase = true)

    fun assignedName(expression: KtBinaryExpression): String? =
        when (val left = expression.left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        }

    /** Calls to one cookie attribute in a builder chain. */
    class AttributeState(val absent: Boolean, val enabled: Boolean) {
      companion object {
        fun create(calls: List<KtCallExpression>, name: String): AttributeState {
          val matching = calls.filter { it.calleeName == name }
          val enabled = matching.any {
            it.argumentExpressions.singleOrNull()?.isBooleanLiteral(false) != true
          }
          return AttributeState(absent = matching.isEmpty(), enabled = enabled)
        }
      }
    }
  }
}
