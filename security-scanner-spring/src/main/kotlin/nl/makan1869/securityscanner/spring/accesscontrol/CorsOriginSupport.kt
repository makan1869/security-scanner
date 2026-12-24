package nl.makan1869.securityscanner.spring.accesscontrol

import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.psi.KtArrayAccessExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers that classify the origin values passed to Spring CORS and WebSocket configuration.

private const val HTTP_SCHEME = "http://"
private val LOCAL_HOSTS = setOf("localhost", "127.0.0.1", "[::1]")
private val HEADER_READERS = setOf("getHeader", "getFirst", "getFirstHeader")

/** Describes why an origin argument trusts too many origins, or `null` when it is fine. */
internal fun KtExpression.originProblem(): String? =
    when {
      containsWildcard() -> "CORS allows any origin"
      weakLiteralOrigin() != null -> weakLiteralOrigin()
      readsOriginHeader() -> "CORS reflects the Origin request header, so it allows any origin"
      else -> null
    }

/** `true` if the expression contains the literal origin `*`. */
internal fun KtExpression.containsWildcard(): Boolean =
    stringLiterals().any { it.entries.joinToString("") { entry -> entry.text } == "*" }

/** Describes a literal `null` origin or a plain http origin (except local hosts), or `null`. */
internal fun KtExpression.weakLiteralOrigin(): String? =
    stringLiterals().firstNotNullOfOrNull { literal ->
      val value = literal.constantStringValue()?.trim()
      when {
        value == null -> null
        value == "null" -> "CORS trusts the null origin"
        value.startsWith(HTTP_SCHEME, ignoreCase = true) && !value.isLocalHttpOrigin() ->
            "CORS trusts a plain http origin"
        else -> null
      }
    }

private fun KtExpression.stringLiterals(): List<KtStringTemplateExpression> =
    collectDescendantsOfType<KtStringTemplateExpression>() +
        listOfNotNull(this as? KtStringTemplateExpression)

private fun String.isLocalHttpOrigin(): Boolean {
  val authority = substring(HTTP_SCHEME.length).substringBefore('/')
  val host = if (authority.startsWith("[")) authority.substringBefore(']') + "]" else authority
  return host.substringBefore(':').lowercase() in LOCAL_HOSTS || host.lowercase() in LOCAL_HOSTS
}

private fun KtExpression.readsOriginHeader(): Boolean {
  val references =
      collectDescendantsOfType<KtNameReferenceExpression>() +
          listOfNotNull(this as? KtNameReferenceExpression)
  return isOriginHeaderRead() ||
      references.any {
        val resolved = it.resolveLocalValue()
        resolved !== it && resolved.isOriginHeaderRead() && !it.isExaminedByCondition()
      }
}

// An `if` or `when` that examines the variable may validate the origin.
private fun KtNameReferenceExpression.isExaminedByCondition(): Boolean {
  val name = getReferencedName()
  val function = getParentOfType<KtNamedFunction>(strict = true) ?: return false
  val conditions =
      function.collectDescendantsOfType<KtIfExpression>().mapNotNull { it.condition } +
          function.collectDescendantsOfType<KtWhenExpression>().mapNotNull {
            it.subjectExpression
          }
  return conditions.any { it.text.contains(name) }
}

private fun KtExpression.isOriginHeaderRead(): Boolean =
    (collectDescendantsOfType<KtExpression>() + this).any {
      when (it) {
        is KtCallExpression ->
            it.calleeName in HEADER_READERS && it.argument(0)?.isOriginName() == true
        is KtArrayAccessExpression -> it.indexExpressions.singleOrNull()?.isOriginName() == true
        is KtDotQualifiedExpression ->
            it.selectorName == "origin" && it.receiverExpression.text.endsWith("headers")
        else -> false
      }
    }

private fun KtExpression.isOriginName(): Boolean =
    constantStringValue().equals("Origin", ignoreCase = true)
