package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression

/**
 * Simple name of the last segment of a type reference: `java.io.IOException?` gives `IOException`.
 */
@InternalSecurityScannerApi
fun String.simpleTypeName(): String =
    substringBefore('<').removeSuffix("?").trim().substringAfterLast('.')

/** `true` if the call is `receiver.name(...)` where the receiver is a bare name. */
@InternalSecurityScannerApi
fun KtCallExpression.isCallOn(receiverNames: Set<String>, name: String): Boolean {
  if (calleeName != name) return false
  val receiver = (parent as? KtQualifiedExpression)?.receiverExpression
  return receiver is KtNameReferenceExpression && receiver.getReferencedName() in receiverNames
}

/** `true` if the expression is a qualified access `variable.<selector>` on one of the variables. */
@InternalSecurityScannerApi
fun KtExpression.isAccessOn(variables: Set<String>, selectors: Set<String>): Boolean {
  if (this !is KtQualifiedExpression) return false
  val receiver = receiverExpression
  return receiver is KtNameReferenceExpression &&
      receiver.getReferencedName() in variables &&
      selectorName in selectors
}
