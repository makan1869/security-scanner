package nl.makan1869.securityscanner.core.supplychain

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingLambdaCall
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.getQualifiedExpressionForSelector
import org.jetbrains.kotlin.psi.psiUtil.parents

private val URL_CALL_NAMES: Set<String> =
    setOf("maven", "ivy", "uri", "URI", "create", "url", "setUrl")

private fun KtExpression.scriptUrl(): String? =
    when (val expression = unwrapParentheses()) {
      is KtCallExpression ->
          if (expression.calleeName in URL_CALL_NAMES) {
            expression.argumentExpressions.firstOrNull()?.scriptUrl()
          } else {
            null
          }
      is KtStringTemplateExpression -> expression.entries.joinToString("") { it.text }
      else -> null
    }

private fun KtCallExpression.isInsideCall(name: String): Boolean = parents.any {
  (it as? KtCallExpression)?.calleeName == name
}

/**
 * Reports Gradle dependency repositories that use plain HTTP or allow an insecure protocol. An
 * attacker on the network path can change artifacts that Gradle downloads over HTTP. The rule
 * allows the URLs `http://localhost` and `http://127.0.0.1`. The rule also checks `buildscript {
 * repositories { } }` and `pluginManagement { repositories { } }`.
 *
 * The rule reports `jcenter()` inside `repositories { }`. JCenter is sunset and read-only. Use
 * `mavenCentral()` instead.
 *
 * The rule reports remote build scripts that use plain HTTP: `apply(from = "http://...")`,
 * `apply(from = uri("http://..."))` and `apply { from("http://...") }`. Gradle runs these scripts
 * with full build privileges.
 *
 * The option `reportMavenLocal` reports `mavenLocal()` inside `repositories { }`. The build then
 * depends on the content of `~/.m2`. The rule does not report it inside `publishing { repositories
 * { } }`.
 *
 * The option `reportRemoteScripts` reports each remote script from `apply(from = ...)`, also with
 * HTTPS. Such a script is unpinned code that runs at build time.
 *
 * See the OWASP Software Supply Chain Security and Vulnerable Dependency Management cheat sheets.
 *
 * Noncompliant:
 * ```kotlin
 * repositories {
 *   jcenter()
 *   maven("http://repo.example.com/maven")
 *   maven {
 *     url = uri("http://repo.example.com/maven")
 *     isAllowInsecureProtocol = true
 *   }
 * }
 * apply(from = "http://example.com/build.gradle.kts")
 * ```
 *
 * Compliant:
 * ```kotlin
 * repositories {
 *   mavenCentral()
 *   maven("https://repo.example.com/maven")
 *   maven("http://localhost:8081/repository")
 * }
 * ```
 */
class InsecureDependencyRepository(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A03,
        "Access dependency repositories over HTTPS.",
    ) {

  @Configuration(
      "Report mavenLocal() inside repositories blocks. Do not report it inside publishing.",
  )
  private val reportMavenLocal: Boolean by config(false)

  @Configuration("Report each remote script from apply(from = ...), also with HTTPS.")
  private val reportRemoteScripts: Boolean by config(false)

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    checkRepositoryShortcuts(expression)
    checkRemoteScript(expression)
    val name = expression.calleeName
    val inRepository = name in REPOSITORY_CALLS || isInsideRepository(expression)
    if (name == null || !inRepository) return
    val url = if (name in URL_CALLS) expression.urlArgument() else null
    if (url != null && url.isInsecureUrl()) {
      report(
          expression,
          "The repository URL uses plain HTTP. Use HTTPS.",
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

  private fun checkRepositoryShortcuts(call: KtCallExpression) {
    when (call.calleeName) {
      "jcenter" -> {
        if (call.isInsideCall(REPOSITORIES)) {
          report(call, "JCenter is sunset and read-only. Use mavenCentral() instead.")
        }
      }
      "mavenLocal" -> {
        val local =
            reportMavenLocal && call.isInsideCall(REPOSITORIES) && !call.isInsideCall("publishing")
        if (local) {
          report(
              call,
              "mavenLocal() makes the build depend on the content of ~/.m2. " + "Remove it.",
          )
        }
      }
    }
  }

  private fun KtCallExpression.remoteScriptArgument(): KtExpression? {
    val name = calleeName
    if (name == "apply" && getQualifiedExpressionForSelector() == null) {
      return valueArguments
          .firstOrNull { it.getArgumentName()?.asName?.asString() == "from" }
          ?.getArgumentExpression()
    }
    val applyCall = enclosingLambdaCall
    val inApply =
        name == "from" &&
            applyCall?.calleeName == "apply" &&
            applyCall.getQualifiedExpressionForSelector() == null
    return if (inApply) argument(0) else null
  }

  private fun checkRemoteScript(call: KtCallExpression) {
    val name = call.calleeName
    val script = call.remoteScriptArgument() ?: return
    val url = script.scriptUrl() ?: return
    if (url.startsWith("http://", ignoreCase = true) && !LOCAL_URL.containsMatchIn(url)) {
      report(
          call,
          "Gradle fetches the build script over plain HTTP and then runs it. " +
              "Use a local, reviewed script.",
      )
    } else if (reportRemoteScripts && url.startsWith("https://", ignoreCase = true)) {
      report(
          call,
          "A remote build script is unpinned code that runs at build time. " +
              "Put a reviewed copy in the repository.",
      )
    }
  }

  private fun reportInsecureProtocol(element: KtExpression) {
    report(
        element,
        "The repository allows an insecure protocol. Remove allowInsecureProtocol. Use HTTPS.",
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
    const val REPOSITORIES = "repositories"
    val REPOSITORY_CALLS: Set<String> = setOf("maven", "ivy")
    val REPOSITORY_CONTAINERS: Set<String> = REPOSITORY_CALLS + REPOSITORIES
    val URL_CALLS: Set<String> = URL_CALL_NAMES
    val INSECURE_PROTOCOL_PROPERTIES: Set<String> =
        setOf("isAllowInsecureProtocol", "allowInsecureProtocol")
    val LOCAL_URL =
        Regex("""^http://(localhost|127\.0\.0\.1|\[::1])([:/]|$)""", RegexOption.IGNORE_CASE)
  }
}
