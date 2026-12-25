package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val REQUEST_TYPES =
    setOf("HttpServletRequest", "ServletRequest", "ServerHttpRequest", "HttpHeaders")
private val REQUEST_DATA =
    setOf(
        "parameterMap",
        "getParameterMap",
        "reader",
        "getReader",
        "inputStream",
        "getInputStream",
        "headerNames",
        "getHeaderNames",
        "headers",
    )

/**
 * The text of the part of this logger argument that writes whole request data, or `null`. Whole
 * request data is the parameter map, reader, input stream, header names or headers of a request, or
 * the request itself. The variable must be a parameter or local variable of the enclosing function.
 * Its declared type must be `HttpServletRequest`, `ServletRequest`, `ServerHttpRequest` or
 * `HttpHeaders`.
 */
@InternalSecurityScannerApi
fun KtExpression.leakedRequestData(): String? {
  val nodes = listOf(this) + collectDescendantsOfType<KtExpression>()
  val whole =
      nodes.filterIsInstance<KtQualifiedExpression>().firstOrNull { qualified ->
        val receiver = qualified.receiverExpression as? KtNameReferenceExpression
        receiver != null &&
            qualified.selectorName in REQUEST_DATA &&
            qualified.declaredTypeOf(receiver.getReferencedName()) in REQUEST_TYPES
      }
  return whole?.text
      ?: nodes
          .filterIsInstance<KtNameReferenceExpression>()
          .firstOrNull {
            it.isLoggedDirectly(this) && it.declaredTypeOf(it.getReferencedName()) in REQUEST_TYPES
          }
          ?.getReferencedName()
}

// `true` if the code logs the reference itself and does not use it as the receiver of a selector.
private fun KtNameReferenceExpression.isLoggedDirectly(root: KtExpression): Boolean {
  val parent = parent
  return when {
    this === root -> true
    parent is KtStringTemplateEntryWithExpression -> true
    parent is KtBinaryExpression -> parent.operationToken == KtTokens.PLUS
    else -> parent is KtValueArgument && parent.parent?.parent === root.parent?.parent
  }
}

// The declared type name of the parameter or local variable [name] in the enclosing function.
private fun PsiElement.declaredTypeOf(name: String): String? {
  val function = getParentOfType<KtNamedFunction>(strict = true) ?: return null
  val declared =
      function
          .collectDescendantsOfType<KtParameter> { it.name == name }
          .firstOrNull()
          ?.typeReference
          ?: function
              .collectDescendantsOfType<KtProperty> { it.isLocal && it.name == name }
              .firstOrNull()
              ?.typeReference
  return declared?.text?.trimEnd('?')?.substringAfterLast('.')
}
