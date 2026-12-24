package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSqlSinkName
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableDeclaration
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports SQL strings that are built dynamically (string templates, concatenation with
 * non-constants or `String.format`) and passed as the query to Spring `JdbcTemplate`,
 * `NamedParameterJdbcTemplate`, `JdbcClient` or the R2DBC `DatabaseClient`. A local `val` holding
 * such a string that is passed on in the same function is reported as well. Templates that only
 * interpolate `const val`s are fine. The core rule set covers plain JDBC, JPA, Hibernate and jOOQ.
 * A `sql` call on `DSL`, or in a file that imports `org.jooq`, is a jOOQ call and is not reported
 * here.
 *
 * The rule also examines the names that `SimpleJdbcCall` and `SimpleJdbcInsert` use:
 * `withProcedureName`, `withFunctionName`, `withSchemaName`, `withCatalogName` and `withTableName`.
 * It reports them when the argument is a dynamic string or a parameter of a request handler. A
 * constant is safe. Use bind parameters and allow-lists for names, as the OWASP SQL Injection
 * Prevention and Query Parameterization cheat sheets say.
 *
 * `query` and `update` also exist in other libraries (the Vert.x SQL client, Panache), so they are
 * only checked when the receiver looks like a `JdbcTemplate` / `JdbcOperations`: its name, or the
 * declared type of the parameter, property or local `val` it refers to, matches
 * `templateReceiverPattern`.
 *
 * Noncompliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
 * jdbcClient.sql("DELETE FROM orders WHERE id = $id")
 * val sql = "DELETE FROM orders WHERE id = $id"
 * jdbcTemplate.update(sql)
 * SimpleJdbcCall(dataSource).withProcedureName("proc_$name")
 * ```
 *
 * Compliant:
 * ```kotlin
 * jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
 * jdbcClient.sql("SELECT * FROM users WHERE name = :name").param("name", name)
 * jdbcTemplate.queryForList("SELECT * FROM $TABLE") // TABLE is a const val
 * SimpleJdbcCall(dataSource).withProcedureName("find_users")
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

  @Configuration(
      "sink methods whose names other libraries share; they are only checked on receivers " +
          "matching templateReceiverPattern",
  )
  private val templateOnlyMethods: List<String> by config(listOf("query", "update"))

  @Configuration("receiver names that denote a JdbcTemplate / JdbcOperations")
  private val templateReceiverPattern: Regex by
      config("(?i).*(jdbc|template|operations).*") { it.toRegex() }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.dynamicSqlSinkName(sinkMethods)
    val onTemplate = name !in templateOnlyMethods || expression.hasTemplateReceiver()
    if (name != null && onTemplate && !expression.isJooq(name)) {
      report(
          expression,
          "'$name' receives a SQL string built from dynamic values; this allows SQL injection. " +
              "Use bind parameters (? / :name). Pass the values separately.",
      )
    }
    val nameCall = expression.calleeName
    if (
        nameCall in SIMPLE_JDBC_NAME_METHODS &&
            expression.isSimpleJdbcCall() &&
            expression.argument(0)?.isDynamicOrUserInput() == true
    ) {
      report(
          expression,
          "'$nameCall' receives a database object name built from dynamic values or request " +
              "input; this allows SQL injection. Use a constant name or an allow-list.",
      )
    }
  }

  // A jOOQ `DSL.sql` call. The core rule set covers it.
  private fun KtCallExpression.isJooq(name: String): Boolean =
      name == "sql" &&
          (receiverName == "DSL" ||
              importsAny("org.jooq") && receiverName?.let(JDBC_RECEIVER::matches) != true)

  private fun KtCallExpression.isSimpleJdbcCall(): Boolean =
      importsAny("org.springframework.jdbc.core.simple") ||
          receiverExpression?.text?.contains("SimpleJdbc") == true

  private fun KtCallExpression.hasTemplateReceiver(): Boolean {
    val receiver = receiverName
    val declaredType = receiver?.let {
      declaredTypeOf(it)
    } // parameter, property or local val in scope
    return listOfNotNull(receiver, declaredType).any(templateReceiverPattern::matches)
  }

  private fun KtCallExpression.declaredTypeOf(name: String): String? =
      parents
          .flatMap { scope ->
            when (scope) {
              is KtNamedFunction -> scope.valueParameters.asSequence()
              is KtClassOrObject ->
                  scope.primaryConstructorParameters.asSequence() +
                      scope.declarations.asSequence().filterIsInstance<KtProperty>()
              is KtBlockExpression -> scope.statements.asSequence().filterIsInstance<KtProperty>()
              else -> emptySequence<KtCallableDeclaration>()
            }
          }
          .firstOrNull { it.name == name && it.typeReference != null }
          ?.typeReference
          ?.text

  private companion object {
    val SIMPLE_JDBC_NAME_METHODS =
        setOf(
            "withProcedureName",
            "withFunctionName",
            "withSchemaName",
            "withCatalogName",
            "withTableName",
        )

    // Same pattern as in the core rule: receivers that look like Spring JDBC.
    val JDBC_RECEIVER = Regex("(?i).*(jdbc|template|operations|client).*")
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
