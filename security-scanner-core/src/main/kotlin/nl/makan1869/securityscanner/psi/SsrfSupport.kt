package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

// Helpers for server-side request forgery rules. The JDK, OkHttp and Apache HttpClient sinks do
// not depend on a web framework, so the Spring and Quarkus rules share them.

private val URL_OPEN_METHODS = setOf("openConnection", "openStream", "readText", "readBytes")
private val APACHE_REQUESTS = setOf("HttpGet", "HttpPost", "HttpPut", "HttpDelete")
private val URL_BUILDER_ROOTS =
    setOf("fromHttpUrl", "fromUriString", "fromUri", "fromUrl", "fromPath", "fromHttpRequest")
private val HOST_BUILDER_METHODS = setOf("host", "scheme", "uri", "port", "userInfo")
private val FIXED_HOST_PREFIX = Regex("^[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\s]+/")
private val VALIDATOR_NAME = Regex("(?i).*(allow|valid|safe|trust|sanitiz|whitelist|ssrf).*")
private val GUARD_STRING_METHODS = setOf("startsWith", "endsWith")
private val GUARD_HOST_MEMBERS = setOf("host", "authority")

/**
 * The expression that holds the target URL when this call is a request sink. The request sinks are
 * the JDK (`HttpRequest.newBuilder(url)`, `.uri(url)`, `URL(url).openConnection()`), OkHttp
 * (`Request.Builder().url(url)`) and Apache HttpClient (`HttpGet(url)`). Gives `null` for all other
 * calls.
 */
@InternalSecurityScannerApi
fun KtCallExpression.genericSsrfTarget(): KtExpression? =
    when {
      calleeName == "newBuilder" && receiverName == "HttpRequest" -> argument(0)
      calleeName == "uri" && receiverExpression != null -> argument(0)
      calleeName in URL_OPEN_METHODS && receiverExpression != null -> urlConstructorArgument()
      calleeName == "url" && isOkHttpBuilderCall() -> argument(0)
      calleeName in APACHE_REQUESTS && receiverExpression == null -> argument(0)
      else -> null
    }

private fun KtCallExpression.isOkHttpBuilderCall(): Boolean =
    receiverExpression?.text?.contains("Request.Builder") == true ||
        receiverExpression != null &&
            containingKtFile.importDirectives.any {
              it.importPath?.pathStr?.startsWith("okhttp3") == true
            }

// The argument of `URL(x)`, `URI.create(x).toURL()` or `URI(x).toURL()` that is the receiver of
// this call, directly or through one local value.
private fun KtCallExpression.urlConstructorArgument(): KtExpression? {
  val receiver = receiverExpression?.resolveLocalValue()?.unwrapParentheses() ?: return null
  val inner =
      if (receiver is KtDotQualifiedExpression && receiver.selectorName == "toURL") {
        receiver.receiverExpression.unwrapParentheses()
      } else {
        receiver
      }
  return when {
    inner is KtCallExpression && inner.calleeName == "URL" -> inner.argument(0)
    inner is KtCallExpression && inner.calleeName == "URI" -> inner.argument(0)
    inner is KtDotQualifiedExpression &&
        inner.selectorName == "create" &&
        (inner.receiverExpression as? KtNameReferenceExpression)?.text == "URI" ->
        (inner.selectorExpression as? KtCallExpression)?.argument(0)
    else -> null
  }
}

/**
 * `true` if [target], the URL of an outgoing request, lets user input choose the host. [isTainted]
 * tells whether an element references user input.
 *
 * Gives `false` when the host is fixed. The host is fixed in these cases:
 * - A literal that starts with `scheme://host/` or with `/`.
 * - A URI builder that starts from a base without user input.
 * - A call to a validation function.
 * - A URI template where user input only fills template variables (this is another argument).
 */
@InternalSecurityScannerApi
fun KtExpression.isHostControlledByUser(isTainted: (PsiElement) -> Boolean): Boolean {
  val expression = unwrapParentheses()
  val value = expression.resolveLocalValue()
  return when {
    expression is KtLambdaExpression -> false
    !isTainted(expression) -> false
    value.hasFixedHost() -> false
    value.isCallToValidator() -> false
    value.isSafeUriBuilderChain(isTainted) -> false
    else -> true
  }
}

private fun KtExpression.isCallToValidator(): Boolean =
    when (this) {
      is KtCallExpression -> calleeName?.let(VALIDATOR_NAME::matches) == true
      is KtDotQualifiedExpression -> selectorName?.let(VALIDATOR_NAME::matches) == true
      else -> false
    }

// The literal text at the start of a template or `+` concatenation fixes the host.
private fun KtExpression.hasFixedHost(): Boolean {
  val prefix = leadingLiteral()
  return prefix.startsWith("/") && !prefix.startsWith("//") ||
      FIXED_HOST_PREFIX.containsMatchIn(prefix)
}

private fun KtExpression.leadingLiteral(): String =
    when (val expression = unwrapParentheses()) {
      is KtStringTemplateExpression ->
          expression.entries
              .takeWhile { it !is KtStringTemplateEntryWithExpression }
              .joinToString("") {
                it.text
              }
      is KtBinaryExpression ->
          if (expression.operationToken == KtTokens.PLUS) {
            expression.left?.leadingLiteral().orEmpty()
          } else {
            ""
          }
      else -> ""
    }

// `UriComponentsBuilder.fromHttpUrl(BASE).path(x).toUriString()`: the base fixes the host, unless
// the chain changes the host itself.
private fun KtExpression.isSafeUriBuilderChain(isTainted: (PsiElement) -> Boolean): Boolean {
  val calls = mutableListOf<KtCallExpression>()
  var current: KtExpression? = this
  while (current != null) {
    val unwrapped = current.unwrapParentheses()
    val next =
        (unwrapped as? KtDotQualifiedExpression)?.let {
          it.selectorExpression to it.receiverExpression
        }
            ?: (unwrapped as? KtSafeQualifiedExpression)?.let {
              it.selectorExpression to it.receiverExpression
            }
    if (next == null) {
      (unwrapped as? KtCallExpression)?.let(calls::add)
      current = null
    } else {
      (next.first as? KtCallExpression)?.let(calls::add)
      current = next.second
    }
  }
  val root = calls.lastOrNull() ?: return false
  val rootArgument = root.argument(0)
  return calls.size > 1 &&
      root.calleeName in URL_BUILDER_ROOTS &&
      rootArgument != null &&
      !isTainted(rootArgument) &&
      calls.none { call ->
        call.calleeName in HOST_BUILDER_METHODS && call.valueArguments.any { isTainted(it) }
      }
}

/**
 * `true` if the function checks the URL that the user controls against an allow-list. The check is
 * one of these:
 * - An `in` or `contains` test.
 * - A `startsWith` or `endsWith` test.
 * - A comparison of the `host`.
 * - A call to a function whose name says that it validates.
 *
 * [isTainted] tells whether an element references user input.
 */
@InternalSecurityScannerApi
fun KtNamedFunction.hasUrlAllowListCheck(isTainted: (PsiElement) -> Boolean): Boolean {
  val inChecks =
      collectDescendantsOfType<KtBinaryExpression>().any { binary ->
        val token = binary.operationToken
        (token == KtTokens.IN_KEYWORD || token == KtTokens.NOT_IN) &&
            binary.left?.let(isTainted) == true ||
            (token == KtTokens.EQEQ || token == KtTokens.EXCLEQ) &&
                listOfNotNull(binary.left, binary.right).any { it.isHostMember(isTainted) }
      }
  return inChecks ||
      collectDescendantsOfType<KtCallExpression>().any { call ->
        when {
          call.calleeName == "contains" ->
              call.valueArguments.any { isTainted(it) } && call.receiverExpression != null
          call.calleeName in GUARD_STRING_METHODS -> call.receiverExpression?.let(isTainted) == true
          call.calleeName == "equals" -> call.receiverExpression?.isHostMember(isTainted) == true
          call.calleeName?.let(VALIDATOR_NAME::matches) == true ->
              call.valueArguments.any { isTainted(it) }
          else -> false
        }
      }
}

private fun KtExpression.isHostMember(isTainted: (PsiElement) -> Boolean): Boolean {
  val expression = unwrapParentheses()
  return expression is KtDotQualifiedExpression &&
      expression.selectorName in GUARD_HOST_MEMBERS &&
      isTainted(expression.receiverExpression)
}
