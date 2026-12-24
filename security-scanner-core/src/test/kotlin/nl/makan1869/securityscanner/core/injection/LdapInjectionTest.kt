package nl.makan1869.securityscanner.core.injection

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
        fun f(ctx: DirContext, u: String) {
            ctx.search("ou=people", "(uid=${'$'}u)", SearchControls())
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
  }

  @Test
  fun `reports filter held in a local variable and shared ldap template search`() {
    val code =
        """
        fun f(ctx: DirContext, t: LdapTemplate, u: String, m: Mapper) {
            val filter = "(cn=${'$'}u)"
            ctx.search("dc=x", filter, SearchControls())
            t.search("ou=people", "(uid=" + u + ")", m)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `does not report encoded values`() {
    val code =
        """
        fun f(ctx: DirContext, u: String) {
            ctx.search("ou=people", "(uid=${'$'}{LdapEncoder.filterEncode(u)})", SearchControls())
            ctx.search("ou=people", "(uid=" + encodeForLDAP(u) + ")", SearchControls())
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report constant filters and non filter strings`() {
    val code =
        """
        fun f(ctx: DirContext, t: LdapTemplate, u: String, m: Mapper, list: List<String>) {
            ctx.search("ou=people", "(objectClass=person)", SearchControls())
            t.search(query().where("uid").`is`(u), m)
            ctx.search("ou=people", "(objectClass=*)", SearchControls())
            list.find { it == "${'$'}u" }
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report spring only sinks`() {
    val code =
        """
        fun f(t: LdapTemplate, u: String) {
            t.authenticate("", "(uid=" + u + ")", "pw")
            t.searchForObject("", "(uid=${'$'}u)", mapper)
            t.findOne(query().filter("(uid=${'$'}u)"), Person::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports dynamic distinguished names`() {
    val code =
        """
        import javax.naming.directory.DirContext
        import javax.naming.ldap.LdapName

        fun f(ctx: DirContext, u: String) {
            ctx.search("uid=${'$'}u,ou=people", "(objectClass=*)", SearchControls())
            ctx.lookup("uid=${'$'}u,ou=people")
            ctx.bind("uid=" + u + ",ou=people", obj)
            ctx.rebind("uid=${'$'}u,ou=people", obj)
            ctx.unbind("uid=${'$'}u,ou=people")
            ctx.createSubcontext("uid=${'$'}u,ou=people")
            LdapName("uid=${'$'}u,ou=people")
            val dn = "uid=${'$'}u,ou=people"
            ctx.lookup(dn)
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(8)
    assertThat(findings.first().message).contains("name")
  }

  @Test
  fun `does not report escaped, constant or unrelated names`() {
    val code =
        """
        import javax.naming.directory.DirContext

        fun f(ctx: DirContext, u: String, ldapTemplate: LdapTemplate, map: Map<String, String>) {
            ctx.lookup("uid=${'$'}{Rdn.escapeValue(u)},ou=people")
            ctx.bind("uid=${'$'}{encodeForDN(u)},ou=people", obj)
            ctx.lookup("uid=admin,ou=people")
            ctx.lookup(u)
            ctx.lookup("java:comp/env/${'$'}u")
            ldapTemplate.lookup("uid=${'$'}u,ou=people")
            LdapName("uid=${'$'}{LdapEncoder.nameEncode(u)},ou=x")
        }

        fun g(u: String) {
            search("uid=${'$'}u", 1)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
