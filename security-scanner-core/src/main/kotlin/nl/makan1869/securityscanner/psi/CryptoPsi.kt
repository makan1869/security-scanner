package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtImportDirective
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtPrefixExpression
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers shared by the cryptography rules (PSI only, matching on simple names).

/**
 * The simple name of a type-like receiver: `MessageDigest` for `MessageDigest.getInstance()` and
 * for `java.security.MessageDigest.getInstance()`. `null` when the receiver is a call or other
 * expression, or when there is no receiver.
 */
@InternalSecurityScannerApi
val KtCallExpression.staticReceiverName: String?
  get() =
      when (val receiver = receiverExpression?.unwrapParentheses()) {
        is KtNameReferenceExpression -> receiver.getReferencedName()
        is KtDotQualifiedExpression ->
            (receiver.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
        else -> null
      }

/** `true` for a call that has no receiver at all, as with a statically imported function. */
@InternalSecurityScannerApi
val KtCallExpression.isUnqualified: Boolean
  get() = receiverExpression == null

/** `true` if this is a call `[receiver].[name]` where [name] is one of [names]. */
@InternalSecurityScannerApi
fun KtCallExpression.isStaticCall(receiver: String, vararg names: String): Boolean =
    staticReceiverName == receiver && calleeName in names

/** The constant string passed as first argument, or `null`. */
@InternalSecurityScannerApi
fun KtCallExpression.firstStringArgument(): String? = argument(0)?.constantStringValue()

/** `true` if the element is part of an `import` directive. */
@InternalSecurityScannerApi
fun KtElement.isInImport(): Boolean = getParentOfType<KtImportDirective>(false) != null

/** `true` for the literal `true`. */
@InternalSecurityScannerApi
fun KtExpression.isTrueLiteral(): Boolean =
    unwrapParentheses().let { it is KtConstantExpression && it.text == "true" }

/**
 * `true` if the expression yields bytes from a literal: `"abc".toByteArray()`, `byteArrayOf(1, 2)`
 * with constants only, or a decode call of a string literal such as `Decoders.BASE64.decode("..")`.
 */
@InternalSecurityScannerApi
fun KtExpression.isLiteralBytes(): Boolean {
  val expression = unwrapParentheses()
  val call = (expression as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression
  return when {
    expression is KtDotQualifiedExpression && call != null ->
        call.calleeName in BYTES_FROM_STRING && expression.receiverExpression.isConstantString() ||
            call.calleeName in DECODERS && call.argument(0)?.isConstantString() == true
    expression is KtCallExpression ->
        expression.calleeName == "byteArrayOf" &&
            expression.valueArguments.isNotEmpty() &&
            expression.valueArguments.all { it.getArgumentExpression()?.isNumberLiteral() == true }
    else -> false
  }
}

private fun KtExpression.isNumberLiteral(): Boolean =
    this is KtConstantExpression ||
        this is KtPrefixExpression && baseExpression is KtConstantExpression

private val BYTES_FROM_STRING = setOf("toByteArray", "encodeToByteArray")
private val DECODERS = setOf("decode", "decodeBase64", "decodeHex", "parseBase64Binary")
