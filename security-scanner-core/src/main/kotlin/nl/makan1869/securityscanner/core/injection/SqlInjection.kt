package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSqlSinkName
import nl.makan1869.securityscanner.psi.hasDynamicSqlArgument
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports SQL, JPQL and HQL strings that the code builds dynamically. Examples are string
 * templates, concatenation with non-constants and `String.format`. The rule examines queries that
 * the code sends to JDBC, JPA, Hibernate or jOOQ. It also examines a local `val` that holds such a
 * string when the same function passes the `val` to a query method. Templates that only use `const
 * val`s are safe.
 *
 * The rule also examines the plain-SQL methods of other libraries. These are jOOQ `DSL.sql`,
 * `field`, `condition`, `table` and `query`, and Hibernate `Restrictions.sqlRestriction` and
 * `Projections.sqlProjection`. They also include Querydsl `Expressions.stringTemplate` and the
 * other template methods. The last ones are JetBrains Exposed `exec`, and Cassandra
 * `SimpleStatement` and session `prepare`. The rule reports them only when the file imports the
 * library or the receiver has the exact name.
 *
 * A template with `{0}` placeholders and constant text is safe. Use bind parameters. See the OWASP
 * SQL Injection Prevention and Query Parameterization cheat sheets. The Spring rule set covers the
 * Spring-specific APIs.
 *
 * Noncompliant:
 * ```kotlin
 * connection.prepareStatement("SELECT * FROM users WHERE name = '$name'")
 * entityManager.createQuery("FROM User u WHERE u.name = '" + name + "'")
 * val sql = "DELETE FROM orders WHERE id = $id"
 * statement.executeUpdate(sql)
 * DSL.sql("SELECT * FROM users WHERE name = '$name'")
 * Restrictions.sqlRestriction("name = '$name'")
 * ```
 *
 * Compliant:
 * ```kotlin
 * connection.prepareStatement("SELECT * FROM users WHERE name = ?")
 * entityManager.createQuery("FROM User u WHERE u.name = :name").setParameter("name", name)
 * statement.executeQuery("SELECT * FROM $TABLE") // TABLE is a const val
 * DSL.sql("SELECT * FROM users WHERE name = {0}", name)
 * ```
 */
class SqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build SQL queries from dynamic strings.",
    ) {

  @Configuration("simple names of methods that take a SQL, JPQL or HQL string as first argument")
  private val sinkMethods: List<String> by config(DEFAULT_SINK_METHODS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.dynamicSqlSinkName(sinkMethods) ?: expression.escapeHatchName()
    if (name != null) {
      report(
          expression,
          "'$name' receives a SQL string built from dynamic values. This allows SQL injection. " +
              "Use bind parameters (? / :name). Pass the values separately.",
      )
    }
  }

  // The name of a plain-SQL call that gets a dynamic SQL string, or null.
  private fun KtCallExpression.escapeHatchName(): String? {
    val name = calleeName
    return if (name != null && isEscapeHatch(name) && hasDynamicSqlArgument()) name else null
  }

  private fun KtCallExpression.isJooq(receiver: String?): Boolean =
      receiver == "DSL" ||
          importsAny("org.jooq") && (receiver == null || !JDBC_RECEIVER.matches(receiver))

  private fun KtCallExpression.isEscapeHatch(name: String): Boolean {
    val receiver = receiverName
    return when {
      name in JOOQ_PLAIN_SQL -> isJooq(receiver)
      receiver == "Restrictions" -> name == "sqlRestriction"
      receiver == "Projections" -> name == "sqlProjection"
      receiver == "Expressions" -> name in QUERYDSL_TEMPLATES
      receiver == "SimpleStatement" -> name == "newInstance" || name == "builder"
      name == "exec" -> importsAny("org.jetbrains.exposed")
      name in CASSANDRA_SESSION_METHODS ->
          receiver != null && SESSION_RECEIVER.matches(receiver) && importsAny("com.datastax")
      else -> false
    }
  }

  private companion object {
    val JOOQ_PLAIN_SQL = setOf("sql", "field", "condition", "table", "query", "resultQuery")
    val QUERYDSL_TEMPLATES =
        setOf("stringTemplate", "booleanTemplate", "numberTemplate", "template")
    val CASSANDRA_SESSION_METHODS = setOf("prepare", "execute", "prepareAsync", "executeAsync")
    val SESSION_RECEIVER = Regex("(?i).*session.*")

    // Spring JDBC receivers. The Spring rule set covers them.
    val JDBC_RECEIVER = Regex("(?i).*(jdbc|template|operations|client).*")
    val DEFAULT_SINK_METHODS =
        listOf(
            "execute",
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
