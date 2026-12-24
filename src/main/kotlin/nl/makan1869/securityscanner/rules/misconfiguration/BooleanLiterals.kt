package nl.makan1869.securityscanner.rules.misconfiguration

import nl.makan1869.securityscanner.internal.unwrapParentheses
import org.jetbrains.kotlin.psi.KtExpression

/** `true` if the expression is the boolean literal [value]. */
internal fun KtExpression.isBooleanLiteral(value: Boolean): Boolean =
    unwrapParentheses().text == value.toString()
