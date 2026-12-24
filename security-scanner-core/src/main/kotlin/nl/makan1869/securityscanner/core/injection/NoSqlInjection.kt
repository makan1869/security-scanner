package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports queries for the MongoDB and Elasticsearch driver APIs that the code builds from dynamic
 * strings. Dynamic means a string template, a concatenation with non-constants, `String.format`, or
 * one local `val` that holds such a string.
 *
 * MongoDB: `Document.parse`, `BsonDocument.parse` and `BasicDBObject.parse` parse a JSON string.
 * `Filters.where` runs JavaScript on the server. `Filters.regex` can cause regex injection and
 * ReDoS. Elasticsearch: `QueryBuilders.wrapperQuery` and `wrapper` (when the file imports
 * `co.elastic` or `org.elasticsearch`) accept a raw JSON query. A constant string is safe. A
 * pattern wrapped in `Pattern.quote(...)` is safe. Pass values as parameters with the query
 * builders, as the OWASP NoSQL Security cheat sheet says. The Spring rule set covers the Spring
 * Data APIs.
 *
 * Noncompliant:
 * ```kotlin
 * Document.parse("{ 'name': '$name' }")
 * Filters.where("this.name == '$name'")
 * Filters.regex("name", "^$prefix")
 * QueryBuilders.wrapperQuery("{ \"term\": { \"name\": \"$name\" } }")
 * ```
 *
 * Compliant:
 * ```kotlin
 * Filters.eq("name", name)
 * Filters.regex("name", "^" + Pattern.quote(prefix))
 * Document.parse("{ 'active': true }")
 * ```
 */
class NoSqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "NoSQL queries should not be built from dynamic strings.",
    ) {

  @Configuration("receivers of 'parse' that turn a JSON string into a MongoDB document")
  private val parseReceivers: List<String> by
      config(listOf("Document", "BasicDBObject", "BsonDocument"))

  @Configuration("simple names of functions that make a regex pattern literal")
  private val regexQuoteFunctions: List<String> by config(listOf("quote", "escape"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val receiver = expression.receiverName
    val store =
        when {
          name == "parse" && receiver in parseReceivers -> MONGODB
          (name == "where" || name == REGEX) && receiver == "Filters" -> MONGODB
          name == "wrapperQuery" -> ELASTICSEARCH
          name == "wrapper" && expression.importsAny("co.elastic", "org.elasticsearch") ->
              ELASTICSEARCH
          else -> null
        }
    if (store != null && expression.hasDynamicQuery(name)) {
      report(
          expression,
          "'$name' receives a $store query built from dynamic values; this allows NoSQL " +
              "injection. Use query builders. Pass values as parameters. Quote regex patterns.",
      )
    }
  }

  private fun KtCallExpression.hasDynamicQuery(name: String): Boolean {
    val argument = argument(if (name == REGEX) 1 else 0) ?: return false
    val parts = argument.withoutByteConversion().resolveLocalValue().dynamicStringParts()
    val quotes = regexQuoteFunctions.toSet()
    return parts != null && (name != "regex" || parts.dynamic.any { !it.isCallTo(quotes) })
  }

  // `x` for `x.toByteArray()`; the expression itself otherwise.
  private fun KtExpression.withoutByteConversion(): KtExpression {
    val call = (this as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression
    return if (selectorName in BYTE_CONVERSIONS && call?.valueArguments?.isEmpty() == true) {
      (this as KtDotQualifiedExpression).receiverExpression
    } else {
      this
    }
  }

  private companion object {
    const val REGEX = "regex"
    const val MONGODB = "MongoDB"
    const val ELASTICSEARCH = "Elasticsearch"
    val BYTE_CONVERSIONS = setOf("toByteArray", "encodeToByteArray")
  }
}
