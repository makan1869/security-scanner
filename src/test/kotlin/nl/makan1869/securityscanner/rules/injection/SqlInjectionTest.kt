package nl.makan1869.securityscanner.rules.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SqlInjectionTest {

  private val rule = SqlInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports string template passed to jdbc template`() {
    val findings =
        lint(
            """fun f(t: JdbcTemplate, name: String) { t.queryForList("SELECT * FROM u WHERE n = '${'$'}name'") }""",
        )
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
  }

  @Test
  fun `reports concatenation passed to createQuery`() {
    val code =
        """fun f(em: EntityManager, n: String) { em.createQuery("FROM User u WHERE u.n = '" + n + "'") }"""
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `reports String format and native queries`() {
    val code =
        """
        fun f(em: EntityManager, n: String) {
            em.createNativeQuery(String.format("SELECT * FROM %s", n))
            em.createNativeQuery("SELECT * FROM %s".format(n))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `reports jdbc client and database client`() {
    val code =
        """
        fun f(c: JdbcClient, d: DatabaseClient, t: String) {
            c.sql("SELECT * FROM ${'$'}{t}").query()
            d.sql("DELETE FROM " + t).fetch()
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `reports plain jdbc statements`() {
    val code =
        """
        fun f(c: Connection, s: Statement, t: String) {
            c.prepareStatement("SELECT * FROM " + t)
            s.executeQuery("SELECT * FROM ${'$'}t")
            s.addBatch("DELETE FROM ${'$'}t")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports local sql variable passed on in the same function`() {
    val code =
        """
        fun f(t: JdbcTemplate, id: Long) {
            val sql = "DELETE FROM orders WHERE id = ${'$'}id"
            t.update(sql)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report parameterised queries`() {
    val code =
        """
        fun f(t: JdbcTemplate, em: EntityManager, name: String) {
            t.queryForList("SELECT * FROM u WHERE n = ?", name)
            em.createQuery("FROM User u WHERE u.n = :n").setParameter("n", name)
            val sql = "SELECT 1"
            t.queryForObject(sql, Int::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report templates that only interpolate constants`() {
    val code =
        """
        const val TABLE = "users"
        fun f(t: JdbcTemplate) {
            t.queryForList("SELECT * FROM ${'$'}TABLE")
            t.queryForList("SELECT * FROM " + TABLE + " LIMIT " + 10)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report unrelated methods or plain references`() {
    val code =
        """
        fun f(t: JdbcTemplate, sql: String, log: Logger, n: String) {
            t.queryForList(sql)
            log.info("SELECT ${'$'}n")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
