package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.dynamicSqlSinkName
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports queries that the code builds dynamically (string templates, concatenation with
 * non-constants or `String.format`). The code passes these queries to Hibernate with Panache
 * (`find`, `list`, `stream`, `delete`, `update`, `count`) or to the Vert.x reactive SQL client
 * (`query`, `preparedQuery`). The rule recognizes Panache calls on an entity companion
 * (`Person.find(..)`), on a repository (`personRepository`) or without receiver inside a class that
 * extends a `Panache*` type. It recognizes Vert.x calls on a receiver whose name matches
 * `clientNames`. The core rule set covers JPA, Hibernate and JDBC calls.
 *
 * Noncompliant:
 * ```kotlin
 * Person.find("name = '$name'")
 * personRepository.list("status = " + status)
 * pool.query("SELECT * FROM users WHERE name = '$name'").execute()
 * ```
 *
 * Compliant:
 * ```kotlin
 * Person.find("name = ?1", name)
 * personRepository.list("status = :status", Parameters.with("status", status))
 * pool.preparedQuery("SELECT * FROM users WHERE name = $1").execute(Tuple.of(name))
 * ```
 */
class SqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build SQL queries from dynamic strings.",
    ) {

  @Configuration("simple names of Panache methods that take a query string as first argument")
  private val panacheMethods: List<String> by config(DEFAULT_PANACHE_METHODS)

  @Configuration("simple names of Vert.x SQL client methods that take a SQL string")
  private val vertxMethods: List<String> by config(DEFAULT_VERTX_METHODS)

  @Configuration(
      "regular expression matching the names of Vert.x SQL clients, pools and connections",
  )
  private val clientNames: Regex by config(DEFAULT_CLIENT_NAMES) { Regex(it) }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name =
        when {
          expression.isPanacheCall() -> expression.dynamicSqlSinkName(panacheMethods)
          expression.isVertxCall() -> expression.dynamicSqlSinkName(vertxMethods)
          else -> null
        }
    if (name != null) {
      report(
          expression,
          "'$name' receives a query string built from dynamic values. This allows SQL " +
              "injection. Use bind parameters (?1 / :name). Pass the values separately.",
      )
    }
  }

  private fun KtCallExpression.isVertxCall(): Boolean =
      calleeName() in vertxMethods && receiverName?.let(clientNames::matches) == true

  private fun KtCallExpression.isPanacheCall(): Boolean {
    if (calleeName() !in panacheMethods) return false
    val receiver = receiverExpression
    return if (receiver == null) {
      parents.filterIsInstance<KtClassOrObject>().any { it.extendsPanache() }
    } else {
      val name = (receiver as? KtNameReferenceExpression)?.getReferencedName() ?: receiverName
      name != null && (name.first().isUpperCase() || REPOSITORY_NAME.matches(name))
    }
  }

  private fun KtCallExpression.calleeName(): String? =
      (calleeExpression as? KtNameReferenceExpression)?.getReferencedName()

  private fun KtClassOrObject.extendsPanache(): Boolean = superTypeListEntries.any {
    it.typeReference?.text?.substringBefore('<')?.substringAfterLast('.')?.startsWith("Panache") ==
        true
  }

  private companion object {
    val DEFAULT_PANACHE_METHODS = listOf("find", "list", "stream", "delete", "update", "count")
    val DEFAULT_VERTX_METHODS = listOf("query", "preparedQuery")
    const val DEFAULT_CLIENT_NAMES = "(?i).*(pool|client|connection|conn)"
    val REPOSITORY_NAME = Regex(".*(Repository|Repo)")
  }
}
