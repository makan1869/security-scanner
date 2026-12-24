package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class LdapInjectionTest {

  private val rule = LdapInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic filter passed to spring ldap methods`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String) {
            t.authenticate("", "(uid=" + u + ")", "pw")
            t.searchForObject("", "(uid=${'$'}u)", mapper)
            t.findOne(query().filter("(&(objectClass=person)(uid=${'$'}u))"), Person::class.java)
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(3)
    assertThat(findings.first().message).startsWith("[A05:2025]").contains("where(..).is(..)")
  }

  @Test
  fun `reports filter held in a local variable`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String) {
            val filter = "(cn=${'$'}u)"
            t.searchForContext("dc=x", filter, mapper)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report encoded values`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String) {
            t.authenticate("", "(uid=${'$'}{LdapEncoder.filterEncode(u)})", "pw")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report constant filters, query builder and non filter strings`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String, list: List<String>) {
            t.authenticate("", "(objectClass=person)", "pw")
            t.findOne(query().where("uid").`is`(u), Person::class.java)
            list.find { it == "${'$'}u" }
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report the shared search sink`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String, m: Mapper) {
            t.search("ou=people", "(uid=${'$'}u)", m)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
