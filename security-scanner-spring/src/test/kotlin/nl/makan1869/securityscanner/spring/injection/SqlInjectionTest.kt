package nl.makan1869.securityscanner.spring.injection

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
        fun f(t: JdbcTemplate, name: String) {
            t.queryForList("SELECT * FROM u WHERE n = ?", name)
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

  @Test
  fun `does not report core sinks`() {
    val code =
        """
        fun f(c: Connection, s: Statement, em: EntityManager, n: String) {
            c.prepareStatement("SELECT * FROM " + n)
            s.executeQuery("SELECT * FROM ${'$'}n")
            em.createQuery("FROM User u WHERE u.n = '" + n + "'")
            em.createNativeQuery("SELECT * FROM ${'$'}n")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report query or update on receivers that are not a JdbcTemplate`() {
    val code =
        """
        fun f(pool: Pool, name: String) {
            pool.query("SELECT * FROM orders WHERE customer = '${'$'}name'").execute()
            Person.update("name = '${'$'}name' where id = ?1", 1)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports query and update on JdbcTemplate-like receivers`() {
    val code =
        """
        fun f(name: String) {
            jdbcTemplate.query("SELECT * FROM users WHERE name = '${'$'}name'", mapper)
            namedParameterJdbcTemplate.update("DELETE FROM users WHERE name = '${'$'}name'", params)
            jdbcOperations.query("SELECT * FROM users WHERE name = '${'$'}name'", mapper)
            getJdbcTemplate().update("DELETE FROM users WHERE name = '${'$'}name'")
        }

        class Repo(private val db: NamedParameterJdbcOperations) {
            fun g(name: String) = db.query("SELECT * FROM users WHERE name = '${'$'}name'", mapper)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(5)
  }

  @Test
  fun `reports dynamic simple jdbc names`() {
    val code =
        """
        import org.springframework.jdbc.core.simple.SimpleJdbcCall

        @GetMapping("/x")
        fun f(ds: DataSource, n: String, @RequestParam proc: String) {
            SimpleJdbcCall(ds).withProcedureName("p_${'$'}n")
            SimpleJdbcCall(ds).withFunctionName(proc).withSchemaName("s_" + n)
            SimpleJdbcCall(ds).withCatalogName(proc)
            SimpleJdbcInsert(ds).withTableName("t_${'$'}n")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `does not report constant simple jdbc names and look-alikes`() {
    val code =
        """
        fun f(ds: DataSource, n: String) {
            SimpleJdbcCall(ds).withProcedureName("find_users").withSchemaName(SCHEMA)
            SimpleJdbcInsert(ds).withTableName("users")
            SimpleJdbcInsert(ds).withTableName(n)
            builder.withTableName("t_${'$'}n")
            DSL.sql("SELECT * FROM t WHERE n = '${'$'}n'")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
