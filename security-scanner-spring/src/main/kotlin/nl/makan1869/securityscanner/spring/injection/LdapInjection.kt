package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.hasUnencodedDynamicDn
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports LDAP filters and LDAP names that the code builds from dynamic strings. The rule examines
 * Spring LDAP methods such as `searchForObject`, `authenticate`, `find`, `findOne` and
 * `LdapQueryBuilder...filter(...)`. A filter looks like `"(uid=$username)"`. A value is safe when
 * `LdapEncoder.filterEncode(...)` wraps it.
 *
 * The rule also examines distinguished names (DNs) such as `"uid=$user,ou=people"`. It reports a
 * dynamic DN in `LdapUtils.newLdapName(...)` and `LdapNameBuilder.newInstance(...)`. It reports a
 * dynamic DN in `lookup`, `bind`, `rebind` and `unbind` in two cases. In the first case, the
 * receiver has a name like `ldapTemplate`. In the second case, the file imports
 * `org.springframework.ldap` and does not import `javax.naming`. A value is safe when
 * `LdapEncoder.nameEncode(...)`, `encodeForDN(...)` or `Rdn.escapeValue(...)` wraps it.
 * `LdapNameBuilder.add(key, value)` is safe.
 *
 * Use query builders and encoders. See the OWASP LDAP Injection Prevention cheat sheet. The core
 * rule set covers the shared `search` method and the JNDI names.
 *
 * Noncompliant:
 * ```kotlin
 * ldapTemplate.authenticate("", "(uid=$username)", password)
 * ldapTemplate.findOne(query().filter("(uid=$username)"), Person::class.java)
 * ldapTemplate.lookup("uid=$username,ou=people")
 * LdapNameBuilder.newInstance("ou=people,uid=$username")
 * ```
 *
 * Compliant:
 * ```kotlin
 * ldapTemplate.findOne(query().where("uid").`is`(username), Person::class.java)
 * ldapTemplate.authenticate("", "(uid=${LdapEncoder.filterEncode(username)})", password)
 * ldapTemplate.lookup(LdapNameBuilder.newInstance("ou=people").add("uid", username).build())
 * ```
 */
class LdapInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Do not build LDAP filters from input.") {

  @Configuration("simple names of Spring LDAP methods that take an LDAP filter string")
  private val sinkMethods: List<String> by config(DEFAULT_SINK_METHODS)

  @Configuration("simple names of functions that escape a value for use in an LDAP filter")
  private val encoders: List<String> by config(listOf("filterEncode"))

  @Configuration("simple names of functions that escape a value for use in a distinguished name")
  private val dnEncoders: List<String> by config(listOf("nameEncode", "encodeForDN", "escapeValue"))

  @Configuration("simple names of LdapTemplate methods that take a distinguished name")
  private val dnMethods: List<String> by config(listOf("lookup", "bind", "rebind", "unbind"))

  @Configuration("receiver names that denote an LdapTemplate or LdapOperations")
  private val ldapTemplateReceiverPattern: Regex by
      config("(?i).*(ldaptemplate|ldapoperations).*") { it.toRegex() }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    if (name in sinkMethods) {
      checkFilter(expression, name)
    } else if (isDnSink(expression, name) && expression.argument(0)?.isUnsafeDn() == true) {
      report(
          expression,
          "'$name' receives an LDAP name built from dynamic values. This allows LDAP injection. " +
              "Use LdapNameBuilder.add(key, value). " +
              "Alternatively, wrap each value in LdapEncoder.nameEncode().",
      )
    }
  }

  private fun KtExpression.isUnsafeDn(): Boolean = hasUnencodedDynamicDn(dnEncoders.toSet())

  private fun isDnSink(call: KtCallExpression, name: String): Boolean {
    val receiver = call.receiverName
    return when {
      name == "newLdapName" -> receiver == "LdapUtils"
      name == "newInstance" -> receiver == "LdapNameBuilder"
      name in dnMethods ->
          receiver != null && ldapTemplateReceiverPattern.matches(receiver) ||
              call.importsAny("org.springframework.ldap") && !call.importsAny("javax.naming")
      else -> false
    }
  }

  private fun checkFilter(expression: KtCallExpression, name: String) {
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
          "'$name' receives an LDAP filter built from dynamic values. This allows LDAP " +
              "injection. Use LdapQueryBuilder.query().where(..).is(..). " +
              "Alternatively, wrap the value in " +
              "LdapEncoder.filterEncode().",
      )
    }
  }

  private companion object {
    val DEFAULT_SINK_METHODS =
        listOf("searchForObject", "searchForContext", "authenticate", "find", "findOne", "filter")
  }
}
