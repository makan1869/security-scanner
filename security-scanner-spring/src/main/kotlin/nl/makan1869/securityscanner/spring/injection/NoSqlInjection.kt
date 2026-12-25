package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantNames
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.dynamicStringParts
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isCallTo
import nl.makan1869.securityscanner.psi.isConstantLike
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import nl.makan1869.securityscanner.spring.REQUEST_PARAMETER_ANNOTATIONS
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtArrayAccessExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports queries for document stores that the code builds from dynamic strings or from request
 * input. The rule examines the Spring Data APIs. The core rule set covers the MongoDB and
 * Elasticsearch driver APIs (`Document.parse`, `Filters.where`, `wrapperQuery` and others).
 *
 * MongoDB: the rule examines `BasicQuery`, `BasicUpdate`, `executeCommand`, `$where` clauses with a
 * non-constant value, and `regex(..)` with user input. A constant `regex` pattern is safe.
 * Elasticsearch: the rule examines `StringQuery`. The rule examines dynamic strings (string
 * templates, concatenation with non-constants, one local `val` step) and parameters of a request
 * handler.
 *
 * The rule also reports operator injection. A parameter of a request handler can have the declared
 * type `Map`, `MutableMap`, `Document`, `BasicDBObject`, `JsonNode`, `ObjectNode` or `Any`. The
 * parameter must have a request annotation such as `@RequestBody`. The code can pass such a
 * parameter (or `param[...]` or `param.get(..)`) as a value to
 * `Criteria.where(..).is/eq/ne/in(..)`, `Query(..)`, `Document(..)` or `BasicDBObject(..)`. Then
 * the client can send query operators such as `{"$ne": null}`.
 *
 * Use a parameter of a simple type such as `String`. This follows the OWASP NoSQL Security cheat
 * sheet. For a `Map<String, String>`, the rule reports `param[...]` only when the code passes the
 * whole map.
 *
 * Noncompliant:
 * ```kotlin
 * mongoTemplate.find(BasicQuery("{ 'name': '$name' }"), User::class.java)
 * Query(Criteria.where("name").regex(pattern)) // pattern is a @RequestParam
 * Criteria.where("\$where").`is`("this.name == '$name'")
 * operations.search(StringQuery("{ \"match\": { \"name\": \"$name\" } }"), User::class.java)
 * fun login(@RequestBody body: Map<String, Any>) = Query(Criteria.where("user").`is`(body["user"]))
 * ```
 *
 * Compliant:
 * ```kotlin
 * mongoTemplate.find(Query(Criteria.where("name").`is`(name)), User::class.java)
 * Query(Criteria.where("name").regex(Pattern.quote(pattern)))
 * operations.search(NativeQuery.builder().withQuery(matchQuery(name)).build(), User::class.java)
 * fun login(@RequestBody body: LoginRequest) = Query(Criteria.where("user").`is`(body.user))
 * ```
 */
class NoSqlInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build NoSQL queries from dynamic strings.",
    ) {

  @Configuration("simple names of MongoDB methods and constructors that take a JSON string")
  private val mongoSinks: List<String> by
      config(listOf("BasicQuery", "BasicUpdate", "executeCommand"))

  @Configuration("simple names of Elasticsearch methods and constructors that take a JSON string")
  private val elasticsearchSinks: List<String> by config(listOf("StringQuery"))

  @Configuration("simple names of functions that make a regex pattern literal")
  private val regexQuoteFunctions: List<String> by config(listOf("quote", "escape"))

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val store =
        when {
          name in mongoSinks -> MONGODB
          name in elasticsearchSinks -> ELASTICSEARCH
          else -> null
        }
    when {
      store != null -> checkJsonSink(expression, name, store)
      name == "regex" -> checkRegex(expression)
      name in OPERATOR_METHODS -> checkOperator(expression)
      name in OBJECT_CONSTRUCTORS -> checkOperatorValue(expression)
    }
  }

  private fun checkOperator(call: KtCallExpression) {
    checkWhere(call)
    checkOperatorValue(call)
  }

  private fun checkOperatorValue(call: KtCallExpression) {
    val clients = call.clientObjectParameters()
    if (clients.isEmpty()) return
    val isOperator = call.calleeName in OPERATOR_METHODS
    if (isOperator && !call.followsCriteria()) return
    val unsafe = call.argumentExpressions.any { it.isClientObject(clients) }
    if (unsafe) {
      report(
          call,
          "'${call.calleeName}' receives a client-controlled object as query value. The client " +
              "can inject NoSQL operators such as \$ne. Bind the request to a typed class or a " +
              "simple type such as String.",
      )
    }
  }

  // Parameters of a request handler with a client-controlled structure, mapped to the type.
  private fun KtCallExpression.clientObjectParameters(): Map<String, ClientParameter> {
    val function = getParentOfType<KtNamedFunction>(strict = true)
    if (function == null || !function.hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray())) {
      return emptyMap()
    }
    return function.valueParameters
        .filter { it.hasAnnotation(*REQUEST_PARAMETER_ANNOTATIONS.toTypedArray()) }
        .mapNotNull { parameter ->
          val type = parameter.typeReference?.text?.let(::parseType)
          val name = parameter.name
          if (type != null && name != null && type.base in CLIENT_TYPES) name to type else null
        }
        .toMap()
  }

  private fun parseType(text: String): ClientParameter {
    val base = text.substringBefore('<').removeSuffix("?").trim().substringAfterLast('.')
    val value =
        text.substringAfter('<', "").substringBeforeLast('>', "").split(',').lastOrNull()?.trim()
    val untypedValues = value == null || value.isEmpty() || value.removeSuffix("?") in ANY_TYPES
    return ClientParameter(base, untypedValues)
  }

  private fun KtExpression.isClientObject(clients: Map<String, ClientParameter>): Boolean =
      when (val expression = resolveLocalValue()) {
        is KtNameReferenceExpression -> expression.getReferencedName() in clients
        is KtArrayAccessExpression ->
            (expression.arrayExpression as? KtNameReferenceExpression)?.getReferencedName()?.let {
              clients[it]?.untypedValues
            } == true
        is KtDotQualifiedExpression ->
            expression.selectorName == "get" &&
                (expression.receiverExpression as? KtNameReferenceExpression)
                    ?.getReferencedName()
                    ?.let { clients[it]?.untypedValues } == true
        else -> false
      }

  private fun KtCallExpression.followsCriteria(): Boolean =
      receiverExpression
          ?.collectDescendantsOfType<KtCallExpression> { it.calleeName in CRITERIA_FACTORIES }
          ?.isNotEmpty() == true ||
          (receiverExpression as? KtCallExpression)?.calleeName in CRITERIA_FACTORIES

  private data class ClientParameter(val base: String, val untypedValues: Boolean)

  private fun checkJsonSink(call: KtCallExpression, name: String, store: String) {
    val argument = call.argument(0) ?: return
    if (argument.isDynamicOrUserInput()) {
      report(
          call,
          "'$name' receives a $store query built from dynamic values. This allows NoSQL " +
              "injection. Use the Criteria / Query builders. Pass values as parameters.",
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
          "'regex' receives a $MONGODB pattern built from user input. This allows regex " +
              "injection and ReDoS. Wrap the value in Pattern.quote(). " +
              "Alternatively, use an exact match.",
      )
    }
  }

  private fun checkWhere(call: KtCallExpression) {
    val value = call.argument(0) ?: return
    if (value.isConstantLike(call.constantNames()) || !call.followsWhereClause()) return
    report(
        call,
        "'\$where' clause receives a dynamic $MONGODB value. This runs server-side JavaScript " +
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
    val OPERATOR_METHODS = setOf("is", "`is`", "eq", "ne", "in", "`in`")
    val OBJECT_CONSTRUCTORS = setOf("Query", "Document", "BasicDBObject")
    val CLIENT_TYPES =
        setOf("Map", "MutableMap", "Document", "BasicDBObject", "JsonNode", "ObjectNode", "Any")
    val ANY_TYPES = setOf("Any", "*", "Object")
  }
}
