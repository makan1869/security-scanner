package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

private val REDIRECT_FACTORIES = setOf("seeOther", "temporaryRedirect")
private val RESPONSE_TYPES = setOf("Response", "RestResponse")
private val HEADER_CALLS = setOf("header", "putHeader")

/**
 * Reports redirects inside a Quarkus request handler whose target comes from user input. Attackers
 * use such links to send victims to a malicious site from a trusted domain. Redirect only to
 * relative paths that you build yourself. Alternatively, validate the target against an allow-list.
 * The rule covers JAX-RS (`Response.seeOther`, `Response.temporaryRedirect`, `.location`, a
 * `Location` header), Quarkus `RestResponse` and Vert.x `putHeader`.
 *
 * Noncompliant:
 * ```kotlin
 * @GET
 * @Path("/login")
 * fun login(@QueryParam("next") next: String): Response =
 *     Response.seeOther(URI.create(next)).build()
 *
 * @GET
 * @Path("/go")
 * fun go(@RestQuery url: String, response: HttpServerResponse) {
 *   response.putHeader("Location", url).setStatusCode(302).end()
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GET
 * @Path("/login")
 * fun login(): Response = Response.seeOther(URI.create("/home")).build()
 * ```
 */
class OpenRedirect(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Do not take redirect targets from user input.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val isCandidate = name in REDIRECT_FACTORIES || name == "location" || name in HEADER_CALLS
    if (!isCandidate) return
    val userInput = expression.handlerUserInput() ?: return
    val tainted =
        when (name) {
          in REDIRECT_FACTORIES ->
              expression.receiverName in RESPONSE_TYPES && expression.targetIsTainted(0, userInput)
          "location" -> expression.receiverName != null && expression.targetIsTainted(0, userInput)
          else ->
              expression.argument(0)?.isLocationHeader() == true &&
                  expression.targetIsTainted(1, userInput)
        }
    if (tainted) {
      report(
          expression,
          "The redirect target comes from user input (open redirect). Redirect to a fixed " +
              "relative path. Alternatively, validate the target against an allow-list.",
      )
    }
  }

  private fun KtCallExpression.targetIsTainted(index: Int, userInput: UserInput): Boolean {
    val target = argument(index) ?: return false
    return userInput.isTainted(target) && !target.startsWithFixedPath()
  }

  // A target such as "/home/" + id stays on the same host, unlike "//evil.example" or "/\evil".
  private fun KtExpression.startsWithFixedPath(): Boolean {
    var leftmost = unwrapParentheses()
    while (true) {
      leftmost =
          when {
            leftmost is KtDotQualifiedExpression && leftmost.selectorName == "create" ->
                (leftmost.selectorExpression as? KtCallExpression)?.argument(0)
            leftmost is KtCallExpression && leftmost.calleeName == "URI" -> leftmost.argument(0)
            else -> break
          }?.unwrapParentheses() ?: return false
    }
    val prefix = leftmost.leadingText()
    return prefix.startsWith("/") && !prefix.startsWith("//") && !prefix.startsWith("/\\")
  }

  private fun KtExpression.leadingText(): String =
      when (this) {
        is KtStringTemplateExpression ->
            entries.firstOrNull()?.takeIf { it is KtLiteralStringTemplateEntry }?.text.orEmpty()
        is KtBinaryExpression -> left?.unwrapParentheses()?.leadingText().orEmpty()
        else -> ""
      }

  private fun KtExpression.isLocationHeader(): Boolean {
    val expression = unwrapParentheses()
    val name =
        (expression as? KtNameReferenceExpression)?.getReferencedName()
            ?: (expression as? KtDotQualifiedExpression)?.selectorName
            ?: expression.constantStringValue()
    return name.equals("Location", ignoreCase = true)
  }
}
