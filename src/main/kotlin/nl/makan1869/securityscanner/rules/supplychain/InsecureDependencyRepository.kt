package nl.makan1869.securityscanner.rules.supplychain

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argument
import nl.makan1869.securityscanner.internal.argumentExpressions
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.selectorName
import nl.makan1869.securityscanner.internal.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports Gradle dependency repositories that are accessed over plain HTTP, or that explicitly
 * allow an insecure protocol. Artifacts downloaded over HTTP can be tampered with by anyone on the
 * network path (man-in-the-middle), which compromises the build. `http://localhost` and
 * `http://127.0.0.1` are allowed.
 *
 * Noncompliant:
 * ```kotlin
 * repositories {
 *   maven("http://repo.example.com/maven")
 *   maven {
 *     url = uri("http://repo.example.com/maven")
 *     isAllowInsecureProtocol = true
 *   }
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * repositories {
 *   maven("https://repo.example.com/maven")
 *   maven("http://localhost:8081/repository")
 * }
 * ```
 */
class InsecureDependencyRepository(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A03,
        "Dependency repositories should be accessed over HTTPS.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val inRepository = name in REPOSITORY_CALLS || isInsideRepository(expression)
    if (name == null || !inRepository) return
    val url = if (name in URL_CALLS) expression.urlArgument() else null
    if (url != null && url.isInsecureUrl()) {
      report(
          expression,
          "Repository URL uses plain HTTP; use HTTPS so artifacts cannot be tampered with in transit.",
      )
    }
    if (name == "setAllowInsecureProtocol" && expression.argumentExpressions.any { it.isTrue() }) {
      reportInsecureProtocol(expression)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val left = expression.left
    val name =
        when (left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        }
    if (
        expression.operationToken == KtTokens.EQ &&
            name in INSECURE_PROTOCOL_PROPERTIES &&
            expression.right?.isTrue() == true
    ) {
      reportInsecureProtocol(expression)
    }
  }

  private fun reportInsecureProtocol(element: KtExpression) {
    report(
        element,
        "Repository allows an insecure protocol; remove allowInsecureProtocol and use HTTPS.",
    )
  }

  private fun KtCallExpression.urlArgument(): KtExpression? =
      argument(0, "url") ?: argument(0, "uri")

  private fun isInsideRepository(call: KtCallExpression): Boolean =
      call.parents.any { (it as? KtCallExpression)?.calleeName in REPOSITORY_CONTAINERS }

  private fun KtExpression.isTrue() = unwrapParentheses().text == "true"

  private fun KtExpression.isInsecureUrl(): Boolean =
      when (val expression = unwrapParentheses()) {
        is KtCallExpression ->
            expression.calleeName in URL_CALLS &&
                expression.argumentExpressions.firstOrNull()?.isInsecureUrl() == true
        is KtStringTemplateExpression -> expression.isNonLocalHttp()
        else -> false
      }

  private fun KtStringTemplateExpression.isNonLocalHttp(): Boolean {
    val text = entries.joinToString("") { it.text }
    return text.startsWith("http://", ignoreCase = true) && !LOCAL_URL.containsMatchIn(text)
  }

  private companion object {
    val REPOSITORY_CALLS: Set<String> = setOf("maven", "ivy")
    val REPOSITORY_CONTAINERS: Set<String> = REPOSITORY_CALLS + "repositories"
    val URL_CALLS: Set<String> = REPOSITORY_CALLS + setOf("uri", "URI", "create", "url", "setUrl")
    val INSECURE_PROTOCOL_PROPERTIES: Set<String> =
        setOf("isAllowInsecureProtocol", "allowInsecureProtocol")
    val LOCAL_URL =
        Regex("""^http://(localhost|127\.0\.0\.1|\[::1])([:/]|$)""", RegexOption.IGNORE_CASE)
  }
}
