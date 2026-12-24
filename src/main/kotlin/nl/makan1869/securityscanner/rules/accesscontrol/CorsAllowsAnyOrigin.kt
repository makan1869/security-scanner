package nl.makan1869.securityscanner.rules.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argument
import nl.makan1869.securityscanner.internal.argumentExpressions
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

private val ORIGIN_METHODS =
    setOf(
        "allowedOrigins",
        "allowedOriginPatterns",
        "addAllowedOrigin",
        "addAllowedOriginPattern",
        "setAllowedOrigins",
        "setAllowedOriginPatterns",
    )
private val ORIGIN_PROPERTIES = setOf("allowedOrigins", "allowedOriginPatterns")
private val CROSS_ORIGIN_ORIGIN_ARGUMENTS = listOf("origins", "value", "originPatterns")
private val CREDENTIALS = Regex("""allowCredentials\s*(=|\()\s*true""")

/**
 * Reports CORS configuration that allows any origin. Any website could then call the API from a
 * visitor's browser, and with credentials enabled it can read authenticated responses. List the
 * trusted origins explicitly.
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
 * config.allowedOriginPatterns = listOf("*")
 * CorsConfiguration().applyPermitDefaultValues()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @CrossOrigin(origins = ["https://app.example.com"])
 * registry.addMapping("/api").allowedOrigins("https://app.example.com")
 * ```
 */
class CorsAllowsAnyOrigin(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "CORS should not allow any origin.") {

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() != "CrossOrigin") return
    val origins = CROSS_ORIGIN_ORIGIN_ARGUMENTS.mapNotNull { annotationEntry.argument(it) }
    if (origins.isEmpty() || origins.any { it.containsWildcard() }) {
      val credentials = annotationEntry.text.contains(CREDENTIALS)
      report(annotationEntry, message("@CrossOrigin allows any origin", credentials))
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    when {
      expression.calleeName == "applyPermitDefaultValues" ->
          report(
              expression,
              "applyPermitDefaultValues() allows any origin; configure the trusted origins " +
                  "explicitly.",
          )
      expression.calleeName in ORIGIN_METHODS &&
          expression.argumentExpressions.any { it.containsWildcard() } ->
          report(expression, message("CORS allows any origin", expression.chainAllowsCredentials()))
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val target = expression.left
    val name =
        (target as? KtNameReferenceExpression)?.getReferencedName()
            ?: (target as? KtDotQualifiedExpression)?.selectorName
    if (name in ORIGIN_PROPERTIES && expression.right?.containsWildcard() == true) {
      val credentials = expression.parent?.text?.contains(CREDENTIALS) == true
      report(expression, message("CORS allows any origin", credentials))
    }
  }

  private fun KtExpression.containsWildcard(): Boolean =
      (collectDescendantsOfType<KtStringTemplateExpression>() +
              listOfNotNull(this as? KtStringTemplateExpression))
          .any { it.entries.joinToString("") { entry -> entry.text } == "*" }

  private fun KtCallExpression.chainAllowsCredentials(): Boolean {
    var top: KtExpression = this
    while (top.parent is KtDotQualifiedExpression) top = top.parent as KtExpression
    return top.text.contains(CREDENTIALS)
  }

  private fun message(problem: String, credentials: Boolean): String =
      problem +
          if (credentials) {
            " together with credentials; any website can then read authenticated responses. " +
                "List the trusted origins explicitly."
          } else {
            "; list the trusted origins explicitly."
          }
}
