package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SqlInjectionTest {

  private val rule = SqlInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports concatenation passed to createQuery`() {
    val code =
        """fun f(em: EntityManager, n: String) { em.createQuery("FROM User u WHERE u.n = '" + n + "'") }"""
    val findings = lint(code)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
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
        fun f(s: Statement, id: Long) {
            val sql = "DELETE FROM orders WHERE id = ${'$'}id"
            s.executeUpdate(sql)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report parameterised queries`() {
    val code =
        """
        fun f(c: Connection, em: EntityManager, name: String) {
            c.prepareStatement("SELECT * FROM u WHERE n = ?")
            em.createQuery("FROM User u WHERE u.n = :n").setParameter("n", name)
            val sql = "SELECT 1"
            c.prepareStatement(sql)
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
        fun f(s: Statement) {
            s.executeQuery("SELECT * FROM ${'$'}TABLE")
            s.executeQuery("SELECT * FROM " + TABLE + " LIMIT " + 10)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report unrelated methods or plain references`() {
    val code =
        """
        fun f(s: Statement, sql: String, log: Logger, n: String) {
            s.executeQuery(sql)
            log.info("SELECT ${'$'}n")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report spring only sinks`() {
    val code =
        """
        fun f(t: JdbcTemplate, c: JdbcClient, d: DatabaseClient, n: String) {
            t.queryForList("SELECT * FROM u WHERE n = '${'$'}n'")
            t.update("DELETE FROM u WHERE n = '${'$'}n'")
            c.sql("SELECT * FROM ${'$'}n")
            d.sql("DELETE FROM " + n)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports plain sql escape hatches`() {
    val code =
        """
        import org.jooq.impl.DSL
        import org.hibernate.criterion.Restrictions
        import com.querydsl.core.types.dsl.Expressions

        fun f(n: String, dsl: DSLContext, session: CqlSession) {
            DSL.sql("SELECT * FROM t WHERE n = '${'$'}n'")
            dsl.field("lower(" + n + ")")
            dsl.condition("a = ${'$'}n")
            dsl.table("t_${'$'}n")
            Restrictions.sqlRestriction("n = '${'$'}n'")
            Projections.sqlProjection("max(${'$'}n) as m", arrayOf("m"), arrayOf())
            Expressions.stringTemplate("lower(${'$'}n)")
            Expressions.booleanTemplate("${'$'}n = {0}", x)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(8)
  }

  @Test
  fun `reports exposed and cassandra plain sql`() {
    val code =
        """
        import org.jetbrains.exposed.sql.transactions.transaction
        import com.datastax.oss.driver.api.core.CqlSession

        fun f(n: String, cqlSession: CqlSession, session: CqlSession) {
            transaction { exec("DELETE FROM t WHERE n = '${'$'}n'") }
            SimpleStatement.newInstance("SELECT * FROM t WHERE n = '${'$'}n'")
            SimpleStatement.builder("SELECT * FROM t WHERE n = '${'$'}n'")
            cqlSession.prepare("SELECT * FROM t WHERE n = '${'$'}n'")
            session.execute("SELECT * FROM t WHERE n = '${'$'}n'")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `does not report safe plain sql escape hatches`() {
    val code =
        """
        import org.jooq.impl.DSL

        const val T = "t"

        fun f(n: String, dsl: DSLContext, jdbcTemplate: JdbcTemplate) {
            DSL.sql("SELECT * FROM t WHERE n = {0}", n)
            dsl.field("lower(a)")
            dsl.table("${'$'}T")
            dsl.condition(n)
            jdbcTemplate.query("SELECT * FROM t WHERE n = '${'$'}n'", mapper)
            Restrictions.sqlRestriction("n = ?", n, StringType)
            Expressions.stringTemplate("lower({0})", path)
            Expressions.stringTemplate(n)
            exec("DELETE FROM t WHERE n = '${'$'}n'")
            session.prepare("SELECT * FROM t WHERE n = '${'$'}n'")
            Foo.sqlRestriction("n = '${'$'}n'")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report libraries that share names without the import`() {
    val code =
        """
        fun f(n: String, dsl: Foo, session: Bar) {
            dsl.field("lower(${'$'}n)")
            exec("DELETE FROM t WHERE n = '${'$'}n'")
            session.prepare("x ${'$'}n")
            SimpleStatement.newInstance("SELECT '${'$'}n'")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }
}
