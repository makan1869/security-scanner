package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.enclosingLambdaCallName
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports OAuth2 redirect URIs that are not exact HTTPS URIs. An attacker can use a wildcard or an
 * HTTP redirect URI to steal authorization codes and tokens. The rule examines literal arguments of
 * `redirectUri(..)`, `postLogoutRedirectUri(..)` and `redirectUris.add(..)`. It also examines
 * `add(..)` inside a `redirectUris { }` lambda. It reports a URI that contains `*` or starts with
 * `http://`. The rule allows the hosts `localhost`, `127.0.0.1` and `[::1]`. See the OWASP OAuth
 * 2.0 Protocol Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * RegisteredClient.withId("a").redirectUri("https://app*.example.com/callback")
 * RegisteredClient.withId("b").redirectUri("http://app.example.com/callback")
 * RegisteredClient.withId("c").redirectUris { it.add("http://app.example.com/cb") }
 * ```
 *
 * Compliant:
 * ```kotlin
 * RegisteredClient.withId("a").redirectUri("https://app.example.com/callback")
 * RegisteredClient.withId("b").redirectUri("http://localhost:8080/callback")
 * ```
 */
class InsecureOAuth2RedirectUri(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Use exact HTTPS URIs for OAuth2 redirect URIs.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName
    val isRedirectCall =
        name in REDIRECT_CALLS ||
            name == "add" &&
                (expression.receiverName == REDIRECT_URIS ||
                    expression.enclosingLambdaCallName == REDIRECT_URIS)
    if (!isRedirectCall) return
    val uri = expression.argumentExpressions.singleOrNull()?.constantStringValue() ?: return
    if (uri.contains('*')) {
      report(expression, "The redirect URI contains a wildcard. Register an exact HTTPS URI.")
    } else if (isInsecureHttp(uri)) {
      report(expression, "The redirect URI uses HTTP. Register an exact HTTPS URI.")
    }
  }

  private fun isInsecureHttp(uri: String): Boolean {
    if (!uri.startsWith("http://", ignoreCase = true)) return false
    val host = uri.substring("http://".length).takeWhile { it != '/' && it != '?' && it != '#' }
    return LOCAL_HOSTS.none { host.equals(it, true) || host.startsWith("$it:", true) }
  }

  private companion object {
    const val REDIRECT_URIS = "redirectUris"
    val REDIRECT_CALLS = setOf("redirectUri", "postLogoutRedirectUri")
    val LOCAL_HOSTS = listOf("localhost", "127.0.0.1", "[::1]")
  }
}
