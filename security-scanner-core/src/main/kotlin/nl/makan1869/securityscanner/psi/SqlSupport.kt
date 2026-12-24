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
  val parts =
      if (name != null && name in sinkMethods) {
        argument(0, "sql")?.resolveLocalValue()?.dynamicStringParts()
      } else {
        null
      }
  return if (parts != null && parts.literal.isNotBlank()) name else null
}
