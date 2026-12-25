package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.hasUnencodedDynamicDn
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports LDAP filters and LDAP names that the code builds from dynamic strings. A filter looks
 * like `"(uid=$username)"`. The rule examines filters that the code passes to `search`, as in JNDI
 * `DirContext.search`. The name is the same in Spring `LdapTemplate.search`, so the rule examines
 * that call too.
 *
 * The rule also examines distinguished names (DNs) such as `"uid=$user,ou=people"`. It reports a
 * dynamic DN in the first argument of `search` in two cases. In the first case, the second argument
 * is a filter. In the second case, the file imports `javax.naming` and the call has three
 * arguments. It reports a dynamic DN in `lookup`, `bind`, `rebind`, `unbind` and `createSubcontext`
 * when the file imports `javax.naming` or `jakarta.naming`. It also reports a dynamic DN in
 * `LdapName(...)`.
 *
 * A value is safe when an LDAP encoder wraps it. Examples are `encodeForLDAP(...)` and
 * `filterEncode(...)` for filters, and `encodeForDN(...)` and `Rdn.escapeValue(...)` for DNs. Use
 * filter arguments (`{0}`). See the OWASP LDAP Injection Prevention cheat sheet. The Spring rule
 * set covers the other Spring LDAP methods.
 *
 * Noncompliant:
 * ```kotlin
 * ctx.search("ou=people", "(uid=$username)", SearchControls())
 * ctx.lookup("uid=$username,ou=people,dc=example,dc=com")
 * LdapName("uid=$username,ou=people")
 * ```
 *
 * Compliant:
 * ```kotlin
 * ctx.search("ou=people", "(uid=${encodeForLDAP(username)})", SearchControls())
 * ctx.search("ou=people", "(uid={0})", arrayOf(username), SearchControls())
 * ctx.lookup("uid=${Rdn.escapeValue(username)},ou=people,dc=example,dc=com")
 * ```
 */
class LdapInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Do not build LDAP filters from input.") {

  @Configuration("simple names of methods that take an LDAP filter string")
  private val sinkMethods: List<String> by config(listOf("search"))

  @Configuration("simple names of functions that escape a value for use in an LDAP filter")
  private val encoders: List<String> by config(listOf("encodeForLDAP", "filterEncode"))

  @Configuration("simple names of JNDI methods that take a distinguished name as first argument")
  private val dnMethods: List<String> by
      config(listOf("lookup", "bind", "rebind", "unbind", "createSubcontext"))

  @Configuration("simple names of functions that escape a value for use in a distinguished name")
  private val dnEncoders: List<String> by config(listOf("encodeForDN", "nameEncode", "escapeValue"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    when {
      name in sinkMethods && (expression.hasUnsafeFilter() || expression.hasUnsafeSearchBase()) ->
          reportFilter(expression, name)
      name == "LdapName" && expression.hasUnsafeDn() -> reportDn(expression, name)
      name in dnMethods && expression.isJndiCall() && expression.hasUnsafeDn() ->
          reportDn(expression, name)
    }
  }

  private fun KtCallExpression.hasUnsafeFilter(): Boolean {
    val encoderNames = encoders.toSet()
    return argumentExpressions.any { argument ->
      val parts = argument.resolveLocalValue().dynamicStringParts()
      parts != null &&
          '(' in parts.literal &&
          '=' in parts.literal &&
          parts.dynamic.any { !it.isCallTo(encoderNames) }
    }
  }

  private fun KtCallExpression.hasUnsafeSearchBase(): Boolean {
    val filter = argument(1)?.resolveLocalValue()
    val filterLike =
        filter != null &&
            (filter.constantStringValue() ?: filter.dynamicStringParts()?.literal).orEmpty().let {
              '(' in it && '=' in it
            }
    val jndiSearch = valueArguments.size >= 3 && importsAny(*JNDI_PACKAGES)
    return (filterLike || jndiSearch) && hasUnsafeDn()
  }

  private fun KtCallExpression.hasUnsafeDn(): Boolean =
      argument(0)?.hasUnencodedDynamicDn(dnEncoders.toSet()) == true

  // A receiver named like a Spring LdapTemplate belongs to the Spring rule set.
  private fun KtCallExpression.isJndiCall(): Boolean =
      importsAny(*JNDI_PACKAGES) &&
          receiverName?.lowercase()?.let { "ldaptemplate" in it || "ldapoperations" in it } != true

  private fun reportFilter(call: KtCallExpression, name: String) {
    report(
        call,
        "'$name' receives an LDAP filter or name built from dynamic values. This allows LDAP " +
            "injection. Use filter arguments ({0}). Escape names with an LDAP encoder.",
    )
  }

  private fun reportDn(call: KtCallExpression, name: String) {
    report(
        call,
        "'$name' receives an LDAP name built from dynamic values. This allows LDAP injection. " +
            "Escape each value with an LDAP name encoder such as Rdn.escapeValue().",
    )
  }

  private companion object {
    val JNDI_PACKAGES = arrayOf("javax.naming", "jakarta.naming")
  }
}
