package nl.makan1869.securityscanner.spring.accesscontrol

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
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val REST_TEMPLATE_METHODS =
    setOf(
        "getForObject",
        "getForEntity",
        "postForObject",
        "postForEntity",
        "postForLocation",
        "exchange",
        "execute",
        "headForHeaders",
        "delete",
        "put",
        "patchForObject",
        "optionsForAllow",
    )
private val REST_TEMPLATE_RECEIVER = Regex("(?i).*(rest|template).*")
private const val REST_TEMPLATE_TYPE = "RestTemplate"
private val CLIENT_FACTORIES = setOf("WebClient", "RestClient")
private val ENTITY_TYPES = setOf("RequestEntity", "HttpEntity")

/**
 * Reports outgoing HTTP requests inside a Spring handler where user input chooses the URL. The
 * handler can be a request handler, a Spring for GraphQL handler, a STOMP message handler or a
 * Spring Shell command. An attacker can make the server call internal services or cloud metadata
 * endpoints (server-side request forgery).
 *
 * The rule examines these calls:
 * - The first argument of `RestTemplate` methods.
 * - `uri(..)` and `baseUrl(..)` of `RestClient` and `WebClient`, and `WebClient.create(..)`.
 * - `HttpRequest.newBuilder(..)`, `URL(..).openConnection()` and `Request.Builder().url(..)` of
 *   OkHttp.
 * - The Apache `HttpGet`, `HttpPost`, `HttpPut` and `HttpDelete` constructors.
 *
 * The rule does not report user input in the variables of a URI template. It does not report a URL
 * with a fixed scheme and host. It does not report a function that checks the value against an
 * allow-list.
 *
 * Use a fixed base URL. Let the user choose only a path variable or a key. Otherwise, check the
 * host against an allow-list. See the OWASP Server-Side Request Forgery Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/fetch")
 * fun fetch(@RequestParam url: String) = restTemplate.getForObject(url, String::class.java)
 *
 * @GetMapping("/proxy")
 * fun proxy(@RequestParam target: String) = webClient.get().uri(target).retrieve()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/item")
 * fun item(@RequestParam id: String) =
 *     restTemplate.getForObject("https://api.example.com/items/{id}", String::class.java, id)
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
    val userInput =
        expression.handlerUserInput(includeShell = true, includeMessaging = true) ?: return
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
        isRestTemplateCall() -> argument(0)?.takeUnless { it.isEntityObject() }
        calleeName == "baseUrl" && isSpringClientBuilder() -> argument(0)
        calleeName == "create" && receiverName in CLIENT_FACTORIES -> argument(0)
        else -> genericSsrfTarget()
      }

  private fun KtExpression.isEntityObject(): Boolean =
      (this as? KtCallExpression)?.calleeName in ENTITY_TYPES

  private fun KtCallExpression.isSpringClientBuilder(): Boolean =
      receiverExpression?.text?.let { it.contains("WebClient") || it.contains("RestClient") } ==
          true

  private fun KtCallExpression.isRestTemplateCall(): Boolean {
    val name = receiverName
    return calleeName in REST_TEMPLATE_METHODS &&
        name != null &&
        (REST_TEMPLATE_RECEIVER.matches(name) || isDeclaredRestTemplate(name))
  }

  private fun KtCallExpression.isDeclaredRestTemplate(name: String): Boolean =
      receiverExpression is KtNameReferenceExpression &&
          (containingKtFile
              .collectDescendantsOfType<KtProperty> { it.name == name }
              .any {
                it.typeReference?.text == REST_TEMPLATE_TYPE ||
                    (it.initializer as? KtCallExpression)?.calleeName == REST_TEMPLATE_TYPE
              } ||
              containingKtFile
                  .collectDescendantsOfType<KtParameter> { it.name == name }
                  .any {
                    it.typeReference?.text == REST_TEMPLATE_TYPE
                  })
}
