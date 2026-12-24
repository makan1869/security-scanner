package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Returns the simple name of this call if it is one of [sinkMethods] and its SQL argument (the
 * argument named `sql` or the first one) is a string built from non-constant values, either
 * directly or through a local `val` of the enclosing function. Returns `null` otherwise, including
 * for templates that only interpolate `const val`s and for blank or purely dynamic strings.
 */
@InternalSecurityScannerApi
fun KtCallExpression.dynamicSqlSinkName(sinkMethods: Collection<String>): String? {
  val name = calleeName
  return if (name != null && name in sinkMethods && hasDynamicSqlArgument()) name else null
}

/**
 * `true` if the SQL argument of this call (the argument named `sql` or the first one) is a string
 * built from non-constant values with some literal text, directly or through a local `val`.
 */
@InternalSecurityScannerApi
fun KtCallExpression.hasDynamicSqlArgument(): Boolean =
    argument(0, "sql")?.resolveLocalValue()?.dynamicStringParts()?.literal?.isNotBlank() == true
