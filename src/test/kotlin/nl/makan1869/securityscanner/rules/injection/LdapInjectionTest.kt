package nl.makan1869.securityscanner.rules.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class LdapInjectionTest {

  private val rule = LdapInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic filter passed to search`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String, m: Mapper) {
            t.search("ou=people", "(uid=${'$'}u)", m)
            t.authenticate("", "(uid=" + u + ")", "pw")
            t.findOne(query().filter("(&(objectClass=person)(uid=${'$'}u))"), Person::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports filter held in a local variable and JNDI search`() {
    val code =
        """
        fun f(ctx: DirContext, u: String) {
            val filter = "(cn=${'$'}u)"
            ctx.search("dc=x", filter, SearchControls())
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
  }

  @Test
  fun `does not report encoded values`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String, m: Mapper) {
            t.search("ou=people", "(uid=${'$'}{LdapEncoder.filterEncode(u)})", m)
            t.search("ou=people", "(uid=" + encodeForLDAP(u) + ")", m)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report constant filters, query builder and non filter strings`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String, m: Mapper, list: List<String>) {
            t.search("ou=people", "(objectClass=person)", m)
            t.search(query().where("uid").`is`(u), m)
            t.search("ou=${'$'}u", "(objectClass=*)", m)
            list.find { it == "${'$'}u" }
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
