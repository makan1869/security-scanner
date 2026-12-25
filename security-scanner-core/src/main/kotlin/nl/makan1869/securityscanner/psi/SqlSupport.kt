package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Gives the simple name of this call if it is one of [sinkMethods] and its SQL argument is a string
 * built from non-constant values. The SQL argument is the argument named `sql` or the first one.
 * The string can be direct or through a local `val` of the enclosing function. Gives `null`
 * otherwise. This includes templates that only interpolate `const val`s and blank or purely dynamic
 * strings.
 */
@InternalSecurityScannerApi
fun KtCallExpression.dynamicSqlSinkName(sinkMethods: Collection<String>): String? {
  val name = calleeName
  return if (name != null && name in sinkMethods && hasDynamicSqlArgument()) name else null
}

/**
 * `true` if the SQL argument of this call is a string built from non-constant values with some
 * literal text, directly or through a local `val`. The SQL argument is the argument named `sql` or
 * the first one.
 */
@InternalSecurityScannerApi
fun KtCallExpression.hasDynamicSqlArgument(): Boolean =
    argument(0, "sql")?.resolveLocalValue()?.dynamicStringParts()?.literal?.isNotBlank() == true
