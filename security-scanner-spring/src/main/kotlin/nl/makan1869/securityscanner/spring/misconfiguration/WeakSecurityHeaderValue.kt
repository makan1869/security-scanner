package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

private const val DEFAULT_MINIMUM_HSTS_MAX_AGE_SECONDS = 31_536_000

private val CSP_CALLS = setOf("contentSecurityPolicy", "policyDirectives", "setPolicyDirectives")
private val CSP_CONSTRUCTORS = setOf("ContentSecurityPolicyHeaderWriter")
private val HSTS_NAMES = setOf("httpStrictTransportSecurity", "hsts", "HstsHeaderWriter")
private val MAX_AGE_NAMES = setOf("maxAgeInSeconds", "setMaxAgeInSeconds")
private val SUBDOMAIN_NAMES = setOf("includeSubDomains", "setIncludeSubDomains")
private val ALLOW_FROM_STRATEGIES =
    setOf("StaticAllowFromStrategy", "RegExpAllowFromStrategy", "WhiteListedAllowFromStrategy")

/**
 * Reports Spring Security header configuration that uses a weak literal value. The header is
 * present, but it gives little or no protection. Use a strict value. See the OWASP HTTP Headers,
 * Content Security Policy, HTTP Strict Transport Security and Clickjacking Defense Cheat Sheets.
 *
 * The rule reports these values:
 * - A Content-Security-Policy whose `script-src` (or `default-src`, when there is no `script-src`)
 *   contains `'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:` or `http:`, or an `object-src *`. The
 *   rule ignores `'unsafe-inline'` when the same directive has a nonce, a hash or
 *   `'strict-dynamic'`, because browsers then ignore `'unsafe-inline'`. The rule does not report
 *   `'unsafe-inline'` in `style-src`.
 * - An HSTS `maxAgeInSeconds` below the option `minimumHstsMaxAgeSeconds`, and
 *   `includeSubDomains(false)`.
 * - `referrerPolicy(ReferrerPolicy.UNSAFE_URL)`.
 * - `frameOptions` with `allowFrom(..)` or `XFrameOptionsMode.ALLOW_FROM`. Browsers do not support
 *   it, so the page has no clickjacking protection.
 *
 * The rule does not report values that are not literals. To turn off a header, see
 * `SecurityHeadersDisabled`.
 *
 * Noncompliant:
 * ```kotlin
 * http.headers { it.contentSecurityPolicy { csp -> csp.policyDirectives("script-src 'unsafe-inline'") } }
 * http.headers { it.httpStrictTransportSecurity { hsts -> hsts.maxAgeInSeconds(3600) } }
 * http.headers { it.referrerPolicy { r -> r.policy(ReferrerPolicy.UNSAFE_URL) } }
 * http.headers { it.frameOptions { f -> f.allowFrom("https://partner.example.com") } }
 * ```
 *
 * Compliant:
 * ```kotlin
 * http.headers { it.contentSecurityPolicy { csp -> csp.policyDirectives("script-src 'self'; object-src 'none'") } }
 * http.headers { it.httpStrictTransportSecurity { hsts -> hsts.maxAgeInSeconds(31536000) } }
 * http.headers { it.frameOptions { f -> f.sameOrigin() } }
 * ```
 */
class WeakSecurityHeaderValue(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Do not use weak literal values in security headers.",
    ) {

  @Configuration("Minimum accepted literal HSTS max-age in seconds.")
  private val minimumHstsMaxAgeSeconds: Int by config(DEFAULT_MINIMUM_HSTS_MAX_AGE_SECONDS)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val arguments = expression.argumentExpressions
    when {
      name in CSP_CALLS || name in CSP_CONSTRUCTORS ->
          arguments.firstOrNull()?.let { checkPolicy(expression, it) }
      name in MAX_AGE_NAMES -> arguments.firstOrNull()?.let { checkMaxAge(expression, it) }
      name in SUBDOMAIN_NAMES ->
          if (
              arguments.firstOrNull()?.isBooleanLiteral(false) == true &&
                  expression.contextNames().any { it in HSTS_NAMES }
          ) {
            reportSubDomains(expression)
          }
      name == "allowFrom" && "frameOptions" in expression.contextNames() ->
          reportAllowFrom(expression)
      name in ALLOW_FROM_STRATEGIES -> reportAllowFrom(expression)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val name = (expression.left as? KtNameReferenceExpression)?.getReferencedName()
    val value = expression.right
    if (expression.operationToken != KtTokens.EQ || value == null) return
    when (name) {
      "policyDirectives" -> checkPolicy(expression, value)
      "maxAgeInSeconds" ->
          if (expression.contextNames().any { it in HSTS_NAMES }) checkMaxAge(expression, value)
      "includeSubDomains" ->
          if (value.isBooleanLiteral(false) && expression.contextNames().any { it in HSTS_NAMES }) {
            reportSubDomains(expression)
          }
    }
  }

  override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
    super.visitDotQualifiedExpression(expression)
    val receiver = expression.receiverExpression.text
    when {
      expression.selectorName == "UNSAFE_URL" && receiver.endsWith("ReferrerPolicy") ->
          report(
              expression,
              "Referrer-Policy unsafe-url sends the full URL to every site. Use " +
                  "no-referrer or strict-origin-when-cross-origin.",
          )
      expression.selectorName == "ALLOW_FROM" && receiver.endsWith("XFrameOptionsMode") ->
          reportAllowFrom(expression)
    }
  }

  private fun checkPolicy(element: KtExpression, value: KtExpression) {
    val policy = value.resolveLocalValue().constantStringValue() ?: return
    val problem = cspProblem(policy) ?: return
    report(
        element,
        "Content-Security-Policy $problem. Use a strict policy, for example " +
            "script-src 'self' with a nonce, and object-src 'none'.",
    )
  }

  private fun checkMaxAge(element: KtExpression, value: KtExpression) {
    val seconds = value.literalNumber() ?: return
    if (seconds < minimumHstsMaxAgeSeconds) {
      report(
          element,
          "HSTS max-age of $seconds seconds is below the minimum of $minimumHstsMaxAgeSeconds. " +
              "Use a longer max-age.",
      )
    }
  }

  private fun reportSubDomains(element: KtExpression) =
      report(
          element,
          "HSTS does not include subdomains. Use includeSubDomains(true) so that subdomains " +
              "also require HTTPS.",
      )

  private fun reportAllowFrom(element: KtExpression) =
      report(
          element,
          "Browsers do not support X-Frame-Options ALLOW-FROM, so the page has no " +
              "clickjacking protection. Use frameOptions { it.sameOrigin() } or a CSP " +
              "frame-ancestors directive.",
      )
}
