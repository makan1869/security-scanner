package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression

/**
 * Simple names of everything before this call in its call chain. An example is `[builder, User]`
 * for the `password` call in `User.builder().password("x")`.
 */
@InternalSecurityScannerApi
val KtCallExpression.chainNames: List<String>
  get() {
    val names = mutableListOf<String>()
    var current: KtExpression? = (parent as? KtQualifiedExpression)?.receiverExpression
    while (current != null) {
      current = current.unwrapParentheses()
      when (current) {
        is KtQualifiedExpression -> {
          current.selectorName?.let(names::add)
          current = current.receiverExpression
        }
        is KtCallExpression -> {
          current.calleeName?.let(names::add)
          current = null
        }
        is KtNameReferenceExpression -> {
          names += current.getReferencedName()
          current = null
        }
        else -> {
          current = null
        }
      }
    }
    return names
  }
