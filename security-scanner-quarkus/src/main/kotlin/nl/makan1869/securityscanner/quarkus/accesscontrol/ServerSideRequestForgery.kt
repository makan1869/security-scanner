package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.genericSsrfTarget
import nl.makan1869.securityscanner.psi.hasUrlAllowListCheck
import nl.makan1869.securityscanner.psi.isHostControlledByUser
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val VERTX_ABSOLUTE_METHODS =
    setOf("getAbs", "postAbs", "putAbs", "deleteAbs", "patchAbs", "headAbs")
private val BASE_URL_METHODS = setOf("baseUri", "baseUrl")
private val CLIENT_NAME = Regex("(?i).*client.*")

/**
 * Reports outgoing HTTP requests inside a Quarkus resource method, Reactive Routes handler, GraphQL
 * operation or WebSocket message handler where user input chooses the URL. An attacker can make the
 * server call internal services or cloud metadata endpoints (server-side request forgery).
 *
 * The rule examines these calls:
 * - `baseUri(..)` and `baseUrl(..)` of `QuarkusRestClientBuilder` and `RestClientBuilder`.
 * - `target(..)` of a JAX-RS client.
 * - The Vert.x `getAbs`, `postAbs` and `requestAbs` methods.
 * - `HttpRequest.newBuilder(..)`, `URL(..).openConnection()` and `Request.Builder().url(..)` of
 *   OkHttp.
 * - The Apache `HttpGet`, `HttpPost`, `HttpPut` and `HttpDelete` constructors.
 *
 * The rule does not report a URL with a fixed scheme and host. It does not report a function that
 * checks the value against an allow-list.
 *
 * Use a fixed base URL. Let the user choose only a path variable or a key. Otherwise, check the
 * host against an allow-list. See the OWASP Server-Side Request Forgery Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * @GET
 * fun fetch(@QueryParam("url") url: String) =
 *     QuarkusRestClientBuilder.newBuilder().baseUri(URI.create(url)).build(Api::class.java)
 *
 * @GET
 * fun proxy(@QueryParam("url") url: String) = webClient.getAbs(url).send()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GET
 * fun item(@QueryParam("id") id: String) = webClient.getAbs("https://api.example.com/items/" + id).send()
 * ```
 */
class ServerSideRequestForgery(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Do not take the URLs of outgoing requests from user input.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val target = expression.targetUrl() ?: return
    val userInput = expression.handlerUserInput(includeMessaging = true) ?: return
    val function = expression.getParentOfType<KtNamedFunction>(strict = true)
    if (
        target.isHostControlledByUser(userInput::isTainted) &&
            function?.hasUrlAllowListCheck(userInput::isTainted) != true
    ) {
      report(
          expression,
          "The URL of this request comes from user input (server-side request forgery). " +
              "Use a fixed base URL. Let the user choose only a path variable. " +
              "Alternatively, check the host against an allow-list.",
      )
    }
  }

  private fun KtCallExpression.targetUrl(): KtExpression? =
      when {
        calleeName in BASE_URL_METHODS && isRestClientBuilder() -> argument(0)
        calleeName in VERTX_ABSOLUTE_METHODS -> argument(0)
        calleeName == "requestAbs" -> argument(1)
        calleeName == "target" && receiverName?.let(CLIENT_NAME::matches) == true -> argument(0)
        else -> genericSsrfTarget()
      }

  private fun KtCallExpression.isRestClientBuilder(): Boolean =
      receiverExpression?.text?.contains("RestClientBuilder") == true
}
