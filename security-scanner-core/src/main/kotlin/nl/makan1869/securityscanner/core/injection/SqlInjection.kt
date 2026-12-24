package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports SQL, JPQL and HQL strings that are built dynamically (string templates, concatenation
 * with non-constants or `String.format`) and passed as the query to JDBC, Spring JDBC, R2DBC, JPA,
 * Hibernate or jOOQ. A local `val` holding such a string that is passed on in the same function is
 * reported as well. Templates that only interpolate `const val`s are fine.
 *
 * Noncompliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
 * entityManager.createQuery("FROM User u WHERE u.name = '" + name + "'")
 * val sql = "DELETE FROM orders WHERE id = $id"
 * jdbcTemplate.update(sql)
 * ```
 *
 * Compliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
 * entityManager.createQuery("FROM User u WHERE u.name = :name").setParameter("name", name)
 * jdbcTemplate.queryForList("SELECT * FROM $TABLE") // TABLE is a const val
 * ```
 */
class SqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "SQL queries should not be built from dynamic strings.",
    ) {

  @Configuration("simple names of methods that take a SQL, JPQL or HQL string as first argument")
  private val sinkMethods: List<String> by config(DEFAULT_SINK_METHODS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val parts =
        if (name in sinkMethods) {
          expression.argument(0, "sql")?.resolveLocalValue()?.dynamicStringParts()
        } else {
          null
        }
    if (name != null && parts != null && parts.literal.isNotBlank()) {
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
            "execute",
            "sql",
            "createQuery",
            "createNativeQuery",
            "createSQLQuery",
            "createMutationQuery",
            "createSelectionQuery",
            "prepareStatement",
            "prepareCall",
            "executeQuery",
            "executeUpdate",
            "addBatch",
            "fetch",
            "resultQuery",
        )
  }
}
