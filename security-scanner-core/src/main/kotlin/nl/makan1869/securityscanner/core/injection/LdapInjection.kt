package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports LDAP filters built from dynamic strings (for example `"(uid=$username)"`) and passed to
 * `search`, as in JNDI `DirContext.search`. The name is shared with Spring's `LdapTemplate.search`,
 * so that is reported here too. Values wrapped in an LDAP encoder such as `encodeForLDAP(...)` or
 * `filterEncode(...)` are fine. Other Spring LDAP methods are covered by the Spring rule set.
 *
 * Noncompliant:
 * ```kotlin
 * ctx.search("ou=people", "(uid=$username)", SearchControls())
 * ```
 *
 * Compliant:
 * ```kotlin
 * ctx.search("ou=people", "(uid=${encodeForLDAP(username)})", SearchControls())
 * ctx.search("ou=people", "(uid={0})", arrayOf(username), SearchControls())
 * ```
 */
class LdapInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "LDAP filters should not be built from input.") {

  @Configuration("simple names of methods that take an LDAP filter string")
  private val sinkMethods: List<String> by config(listOf("search"))

  @Configuration("simple names of functions that escape a value for use in an LDAP filter")
  private val encoders: List<String> by config(listOf("encodeForLDAP", "filterEncode"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    if (name !in sinkMethods) return
    val encoderNames = encoders.toSet()
    val unsafe =
        expression.argumentExpressions.any { argument ->
          val parts = argument.resolveLocalValue().dynamicStringParts()
          parts != null &&
              '(' in parts.literal &&
              '=' in parts.literal &&
              parts.dynamic.any { !it.isCallTo(encoderNames) }
        }
    if (unsafe) {
      report(
          expression,
          "'$name' receives an LDAP filter built from dynamic values; this allows LDAP " +
              "injection. Use filter arguments ({0}) or escape the value with an LDAP encoder.",
      )
    }
  }
}
