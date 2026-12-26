package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isUnqualified
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFunctionLiteral
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtThisExpression
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// applyPermitDefaultValues() sets the origins to the wildcard only if the origins and the origin
// patterns are null. Origins set later replace the wildcard. addAllowedOrigin(..) and patterns
// set later keep it.
private const val ORIGINS_PROPERTY = "allowedOrigins"
private const val ORIGINS_SETTER = "setAllowedOrigins"
private const val PATTERNS_PROPERTY = "allowedOriginPatterns"
private const val PATTERNS_SETTER = "setAllowedOriginPatterns"
private val SET_LATER = setOf(ORIGINS_PROPERTY, ORIGINS_SETTER)
private val SET_EARLIER = SET_LATER + setOf(PATTERNS_PROPERTY, PATTERNS_SETTER)
private val RECEIVER_SCOPES = setOf("apply", "run", "with")
private val PARAMETER_SCOPES = setOf("also", "let")

private val ORIGIN_METHODS =
    setOf(
        ORIGINS_PROPERTY,
        PATTERNS_PROPERTY,
        "addAllowedOrigin",
        "addAllowedOriginPattern",
        ORIGINS_SETTER,
        PATTERNS_SETTER,
    )
private val ORIGIN_PROPERTIES = setOf(ORIGINS_PROPERTY, PATTERNS_PROPERTY)
private val CROSS_ORIGIN_ORIGIN_ARGUMENTS = listOf("origins", "value", "originPatterns")
private val CREDENTIALS = Regex("""allowCredentials\s*(=|\()\s*true""")

/**
 * Reports CORS configuration that trusts too many origins. Then any website can call the API from
 * the browser of a visitor. With credentials, it can read authenticated responses. List the trusted
 * origins explicitly. See the OWASP HTML5 Security Cheat Sheet.
 *
 * The rule reports these origins: the wildcard `*`, the literal `"null"` and `http://` origins
 * (except localhost and 127.0.0.1). It also reports an origin that the code reads from the `Origin`
 * request header (a reflected origin). It checks `@CrossOrigin`, the CORS registry,
 * `CorsConfiguration`, and the WebSocket and STOMP registrations (`addHandler(..)` and
 * `addEndpoint(..)` with `setAllowedOrigins` or `setAllowedOriginPatterns`). Spring WebSocket only
 * allows the same origin by default, so the rule reports only an explicit wildcard there. Literal
 * `https://` origins are safe.
 *
 * The rule does not report `applyPermitDefaultValues()` when the code sets the origins of the same
 * configuration. `allowedOrigins` before or after the call replaces the wildcard. So does
 * `allowedOriginPatterns` before the call. The rule examines the new value instead. It accepts a
 * call chain and the statements of an `apply`, `run` or `with` block.
 *
 * Noncompliant:
 * ```kotlin
 * @CrossOrigin
 * @GetMapping("/a") fun a() = "a"
 *
 * @CrossOrigin(origins = ["*"])
 * @GetMapping("/b") fun b() = "b"
 *
 * registry.addMapping("/api").allowedOrigins("*")
 * registry.addMapping("/api").allowedOrigins("http://app.example.com")
 * config.allowedOriginPatterns = listOf("*")
 * config.addAllowedOrigin(request.getHeader("Origin"))
 * registry.addHandler(handler, "/ws").setAllowedOrigins("*")
 * registry.addEndpoint("/stomp").setAllowedOriginPatterns("*")
 * CorsConfiguration().applyPermitDefaultValues()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @CrossOrigin(origins = ["https://app.example.com"])
 * registry.addMapping("/api").allowedOrigins("https://app.example.com")
 * registry.addMapping("/dev").allowedOrigins("http://localhost:3000")
 * CorsConfiguration().applyPermitDefaultValues().apply { allowedOrigins = trustedOrigins }
 * ```
 */
class CorsAllowsAnyOrigin(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Do not let CORS allow any origin.") {

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() != "CrossOrigin") return
    val origins = CROSS_ORIGIN_ORIGIN_ARGUMENTS.mapNotNull { annotationEntry.argument(it) }
    val credentials = annotationEntry.text.contains(CREDENTIALS)
    if (origins.isEmpty() || origins.any { it.containsWildcard() }) {
      report(annotationEntry, message("@CrossOrigin allows any origin", credentials))
    } else {
      origins
          .firstNotNullOfOrNull { it.weakLiteralOrigin() }
          ?.let {
            report(annotationEntry, message(it, credentials))
          }
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName == "applyPermitDefaultValues") {
      if (expression.originsReplaced()) return
      report(
          expression,
          "applyPermitDefaultValues() allows any origin. Configure the trusted origins " +
              "explicitly.",
      )
    } else if (expression.calleeName in ORIGIN_METHODS) {
      val problem = expression.argumentExpressions.firstNotNullOfOrNull { it.originProblem() }
      if (problem != null) report(expression, message(problem, expression.chainAllowsCredentials()))
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name = expression.left.assignedName()
    val problem = expression.right?.originProblem()
    if (name in ORIGIN_PROPERTIES && problem != null) {
      val credentials = expression.parent?.text?.contains(CREDENTIALS) == true
      report(expression, message(problem, credentials))
    }
  }

  private fun KtCallExpression.chainAllowsCredentials(): Boolean =
      chainTop().text.contains(CREDENTIALS)

  private fun message(problem: String, credentials: Boolean): String =
      problem +
          if (credentials) {
            " together with credentials. Any website can then read authenticated responses. " +
                "List the trusted origins explicitly."
          } else {
            ". List the trusted origins explicitly."
          }
}

private fun KtExpression.chainTop(): KtExpression {
  var top: KtExpression = this
  while (top.parent is KtDotQualifiedExpression) top = top.parent as KtExpression
  return top
}

private fun KtExpression?.assignedName(): String? =
    (this as? KtNameReferenceExpression)?.getReferencedName()
        ?: (this as? KtDotQualifiedExpression)?.selectorName

// `true` if the code sets the origins of the configuration that applyPermitDefaultValues() changes.
private fun KtCallExpression.originsReplaced(): Boolean =
    if (isUnqualified) blockSetsOrigins() else chainSetsOrigins()

// `x.apply { allowedOriginPatterns = p }.applyPermitDefaultValues().apply { allowedOrigins = o }`
private fun KtCallExpression.chainSetsOrigins(): Boolean {
  val call = parent as? KtDotQualifiedExpression ?: return false
  val earlier =
      generateSequence(call.receiverExpression) {
            (it as? KtDotQualifiedExpression)?.receiverExpression
          }
          .mapNotNull { (it as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression }
  val later =
      generateSequence(call) { it.parent as? KtDotQualifiedExpression }
          .drop(1)
          .mapNotNull { it.selectorExpression as? KtCallExpression }
  return earlier.any { it.scopeSets(SET_EARLIER) } || later.any { it.scopeSets(SET_LATER) }
}

// `config.apply { applyPermitDefaultValues(); allowedOrigins = o }`
private fun KtCallExpression.blockSetsOrigins(): Boolean {
  val block = parent as? KtBlockExpression
  val scope =
      (block?.parent as? KtFunctionLiteral)?.getParentOfType<KtCallExpression>(strict = true)
  if (block == null || scope?.calleeName !in RECEIVER_SCOPES) return false
  val statements = block.statements
  val index = statements.indexOf(this)
  return statements.withIndex().any { (i, statement) ->
    i != index && statement.setsOn(null, if (i < index) SET_EARLIER else SET_LATER)
  }
}

// A scope function call whose lambda sets one of [names] on the object of the scope.
private fun KtCallExpression.scopeSets(names: Set<String>): Boolean {
  val lambda = lambdaArguments.firstOrNull()?.getLambdaExpression()
  val receiver = if (calleeName in PARAMETER_SCOPES) lambda?.parameterName() else null
  val scoped = calleeName in RECEIVER_SCOPES || calleeName in PARAMETER_SCOPES
  return scoped && lambda?.bodyExpression?.statements.orEmpty().any { it.setsOn(receiver, names) }
}

private fun KtLambdaExpression.parameterName(): String =
    valueParameters.singleOrNull()?.name ?: "it"

// The statement assigns or calls one of [names] on [receiver]. A `null` receiver is the implicit
// receiver or `this`.
private fun KtExpression.setsOn(receiver: String?, names: Set<String>): Boolean {
  val assignment = this as? KtBinaryExpression
  if (assignment != null) {
    return assignment.operationToken == KtTokens.EQ &&
        assignment.left.assignedName() in names &&
        assignment.left.receiverMatches(receiver)
  }
  val call = (this as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression ?: this
  return call is KtCallExpression &&
      call.calleeName in names &&
      if (call === this) receiver == null else receiverMatches(receiver)
}

private fun KtExpression?.receiverMatches(receiver: String?): Boolean =
    when (this) {
      is KtNameReferenceExpression -> receiver == null
      is KtDotQualifiedExpression ->
          if (receiver == null) {
            receiverExpression is KtThisExpression
          } else {
            receiverExpression.text == receiver
          }
      else -> false
    }
