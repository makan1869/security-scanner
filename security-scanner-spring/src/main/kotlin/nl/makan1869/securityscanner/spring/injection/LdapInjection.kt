package nl.makan1869.securityscanner.spring.injection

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
 * Spring LDAP specific methods such as `searchForObject`, `authenticate`, `find` or
 * `LdapQueryBuilder...filter(...)`. Values wrapped in `LdapEncoder.filterEncode(...)` are fine. The
 * shared `search` method is covered by the core rule set.
 *
 * Noncompliant:
 * ```kotlin
 * ldapTemplate.authenticate("", "(uid=$username)", password)
 * ldapTemplate.findOne(query().filter("(uid=$username)"), Person::class.java)
 * ```
 *
 * Compliant:
 * ```kotlin
 * ldapTemplate.findOne(query().where("uid").`is`(username), Person::class.java)
 * ldapTemplate.authenticate("", "(uid=${LdapEncoder.filterEncode(username)})", password)
 * ```
 */
class LdapInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "LDAP filters should not be built from input.") {

  @Configuration("simple names of Spring LDAP methods that take an LDAP filter string")
  private val sinkMethods: List<String> by config(DEFAULT_SINK_METHODS)

  @Configuration("simple names of functions that escape a value for use in an LDAP filter")
  private val encoders: List<String> by config(listOf("filterEncode"))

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
              "injection. Use LdapQueryBuilder.query().where(..).is(..) or wrap the value in " +
              "LdapEncoder.filterEncode().",
      )
    }
  }

  private companion object {
    val DEFAULT_SINK_METHODS =
        listOf("searchForObject", "searchForContext", "authenticate", "find", "findOne", "filter")
  }
}
