package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.dynamicSqlSinkName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports SQL strings that are built dynamically (string templates, concatenation with
 * non-constants or `String.format`) and passed as the query to Spring `JdbcTemplate`,
 * `NamedParameterJdbcTemplate`, `JdbcClient` or the R2DBC `DatabaseClient`. A local `val` holding
 * such a string that is passed on in the same function is reported as well. Templates that only
 * interpolate `const val`s are fine. Plain JDBC, JPA, Hibernate and jOOQ are covered by the core
 * rule set.
 *
 * Noncompliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
 * jdbcClient.sql("DELETE FROM orders WHERE id = $id")
 * val sql = "DELETE FROM orders WHERE id = $id"
 * jdbcTemplate.update(sql)
 * ```
 *
 * Compliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
 * jdbcClient.sql("SELECT * FROM users WHERE name = :name").param("name", name)
 * jdbcTemplate.queryForList("SELECT * FROM $TABLE") // TABLE is a const val
 * ```
 */
class SqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "SQL queries should not be built from dynamic strings.",
    ) {

  @Configuration("simple names of Spring methods that take a SQL string as first argument")
  private val sinkMethods: List<String> by config(DEFAULT_SINK_METHODS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.dynamicSqlSinkName(sinkMethods)
    if (name != null) {
      report(
          expression,
          "'$name' receives a SQL string built from dynamic values; this allows SQL injection. " +
              "Use bind parameters (? / :name) and pass the values separately.",
      )
    }
  }

  private companion object {
    val DEFAULT_SINK_METHODS =
        listOf(
            "query",
            "queryForObject",
            "queryForList",
            "queryForMap",
            "queryForRowSet",
            "queryForStream",
            "update",
            "batchUpdate",
            "sql",
        )
  }
}
