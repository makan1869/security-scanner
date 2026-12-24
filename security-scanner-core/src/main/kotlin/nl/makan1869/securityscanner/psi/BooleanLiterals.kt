package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtExpression

/** `true` if the expression is the boolean literal [value]. */
@InternalSecurityScannerApi
fun KtExpression.isBooleanLiteral(value: Boolean): Boolean =
    unwrapParentheses().text == value.toString()
