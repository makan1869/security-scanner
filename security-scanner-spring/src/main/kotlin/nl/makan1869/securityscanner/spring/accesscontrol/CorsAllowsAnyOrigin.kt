package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

// Only these replace the wildcard of applyPermitDefaultValues(). addAllowedOrigin(..) keeps it.
private const val ORIGINS_PROPERTY = "allowedOrigins"
private const val ORIGINS_SETTER = "setAllowedOrigins"

private val ORIGIN_METHODS =
    setOf(
        ORIGINS_PROPERTY,
        "allowedOriginPatterns",
        "addAllowedOrigin",
        "addAllowedOriginPattern",
        ORIGINS_SETTER,
        "setAllowedOriginPatterns",
    )
private val ORIGIN_PROPERTIES = setOf(ORIGINS_PROPERTY, "allowedOriginPatterns")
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
 * The rule does not report `applyPermitDefaultValues()` when the same call chain sets
 * `allowedOrigins`. That value replaces the wildcard. The rule examines the new value instead.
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
      if (expression.chainSetsOrigins()) return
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
    val target = expression.left
    val name =
        (target as? KtNameReferenceExpression)?.getReferencedName()
            ?: (target as? KtDotQualifiedExpression)?.selectorName
    val problem = expression.right?.originProblem()
    if (name in ORIGIN_PROPERTIES && problem != null) {
      val credentials = expression.parent?.text?.contains(CREDENTIALS) == true
      report(expression, message(problem, credentials))
    }
  }

  private fun KtCallExpression.chainSetsOrigins(): Boolean {
    var top: KtExpression = this
    while (top.parent is KtDotQualifiedExpression) top = top.parent as KtExpression
    val assigns =
        top.collectDescendantsOfType<KtBinaryExpression>().any {
          it.operationToken == KtTokens.EQ && it.left.assignedName() == ORIGINS_PROPERTY
        }
    return assigns ||
        top.collectDescendantsOfType<KtCallExpression>().any {
          it.calleeName == ORIGINS_SETTER
        }
  }

  private fun KtExpression?.assignedName(): String? =
      (this as? KtNameReferenceExpression)?.getReferencedName()
          ?: (this as? KtDotQualifiedExpression)?.selectorName

  private fun KtCallExpression.chainAllowsCredentials(): Boolean {
    var top: KtExpression = this
    while (top.parent is KtDotQualifiedExpression) top = top.parent as KtExpression
    return top.text.contains(CREDENTIALS)
  }

  private fun message(problem: String, credentials: Boolean): String =
      problem +
          if (credentials) {
            " together with credentials. Any website can then read authenticated responses. " +
                "List the trusted origins explicitly."
          } else {
            ". List the trusted origins explicitly."
          }
}
