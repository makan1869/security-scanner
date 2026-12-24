package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantNames
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.isConstantLike
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.unwrapParentheses
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression

/**
 * Reports queries for document stores that are built from dynamic strings (string templates,
 * concatenation with non-constants, one local `val` hop) or from the parameters of a request
 * handler.
 *
 * MongoDB: `BasicQuery`, `BasicUpdate`, `Document.parse`, `BasicDBObject.parse`, `executeCommand`,
 * `$where` clauses with a non-constant value, and `regex(..)` with user input. Elasticsearch:
 * `StringQuery`, `wrapperQuery` and `wrapper`. A constant `regex` pattern is fine.
 *
 * Noncompliant:
 * ```kotlin
 * mongoTemplate.find(BasicQuery("{ 'name': '$name' }"), User::class.java)
 * Document.parse("{ 'age': $age }")
 * Query(Criteria.where("name").regex(pattern)) // pattern is a @RequestParam
 * Criteria.where("\$where").`is`("this.name == '$name'")
 * operations.search(StringQuery("{ \"match\": { \"name\": \"$name\" } }"), User::class.java)
 * ```
 *
 * Compliant:
 * ```kotlin
 * mongoTemplate.find(Query(Criteria.where("name").`is`(name)), User::class.java)
 * Query(Criteria.where("name").regex(Pattern.quote(pattern)))
 * operations.search(NativeQuery.builder().withQuery(matchQuery(name)).build(), User::class.java)
 * ```
 */
class NoSqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "NoSQL queries should not be built from dynamic strings.",
    ) {

  @Configuration("simple names of MongoDB methods and constructors that take a JSON string")
  private val mongoSinks: List<String> by
      config(listOf("BasicQuery", "BasicUpdate", "executeCommand"))

  @Configuration("simple names of Elasticsearch methods and constructors that take a JSON string")
  private val elasticsearchSinks: List<String> by
      config(listOf("StringQuery", "wrapperQuery", "wrapper"))

  @Configuration("receivers of 'parse' that turn a JSON string into a MongoDB document")
  private val parseReceivers: List<String> by
      config(listOf("Document", "BasicDBObject", "BsonDocument"))

  @Configuration("simple names of functions that make a regex pattern literal")
  private val regexQuoteFunctions: List<String> by config(listOf("quote", "escape"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val store =
        when {
          name in mongoSinks -> MONGODB
          name in elasticsearchSinks -> ELASTICSEARCH
          name == "parse" && expression.receiverName in parseReceivers -> MONGODB
          else -> null
        }
    when {
      store != null -> checkJsonSink(expression, name, store)
      name == "regex" -> checkRegex(expression)
      name == "is" || name == "`is`" -> checkWhere(expression)
    }
  }

  private fun checkJsonSink(call: KtCallExpression, name: String, store: String) {
    val argument = call.argument(0) ?: return
    if (argument.isDynamicOrUserInput()) {
      report(
          call,
          "'$name' receives a $store query built from dynamic values; this allows NoSQL " +
              "injection. Use the Criteria / Query builders and pass values as parameters.",
      )
    }
  }

  private fun checkRegex(call: KtCallExpression) {
    val argument = call.argument(0) ?: return
    val value = argument.resolveLocalValue()
    val parts = value.dynamicStringParts()?.dynamic ?: listOf(value)
    val userInput = call.userInputParameterNames()
    val quotes = regexQuoteFunctions.toSet()
    if (parts.any { !it.isCallTo(quotes) && it.referencesAny(userInput) }) {
      report(
          call,
          "'regex' receives a $MONGODB pattern built from user input; this allows regex " +
              "injection and ReDoS. Wrap the value in Pattern.quote() or use an exact match.",
      )
    }
  }

  private fun checkWhere(call: KtCallExpression) {
    val value = call.argument(0) ?: return
    if (value.isConstantLike(call.constantNames()) || !call.followsWhereClause()) return
    report(
        call,
        "'\$where' clause receives a dynamic $MONGODB value; this runs server-side JavaScript " +
            "and allows NoSQL injection. Use Criteria operators with parameters instead.",
    )
  }

  private fun KtCallExpression.followsWhereClause(): Boolean {
    val receiver = receiverExpression?.unwrapParentheses()
    val criteria =
        when (receiver) {
          is KtCallExpression -> receiver
          is KtDotQualifiedExpression -> receiver.selectorExpression as? KtCallExpression
          else -> null
        }
    val key = criteria?.argument(0)?.constantStringValue()?.removePrefix("\\")
    return criteria?.calleeName in CRITERIA_FACTORIES && key == "\$where"
  }

  private companion object {
    const val MONGODB = "MongoDB"
    const val ELASTICSEARCH = "Elasticsearch"
    val CRITERIA_FACTORIES = setOf("where", "and", "Criteria")
  }
}
