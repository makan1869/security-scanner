package nl.makan1869.securityscanner.core.logging

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.leakedRequestData
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports log statements that write credentials or other secrets, such as passwords, tokens, API
 * keys or the `Authorization` header. Log files are widely readable and long lived. Secrets in them
 * leak to everyone with access to the logs. The rule reports only referenced values, not words in
 * string literals.
 *
 * The rule also reports whole request data. Whole request data is the parameter map, the reader,
 * the input stream, the header names, the headers and the request object itself. The same function
 * must declare the variable with the type `HttpServletRequest`, `ServletRequest`,
 * `ServerHttpRequest` or `HttpHeaders`. The rule does not report one header such as `User-Agent`,
 * the URI or the method.
 *
 * Noncompliant:
 * ```kotlin
 * log.info("Login of ${user.name} with password $password")
 * logger.debug { "token=" + token }
 * log.info("Request headers: {}", request.headerNames)
 * log.info("Auth: {}", request.getHeader("Authorization"))
 * log.debug("Parameters: {}", request.parameterMap)
 * ```
 *
 * Compliant:
 * ```kotlin
 * log.info("Password reset requested for user ${user.id}")
 * log.debug("Token length {}", token.length)
 * ```
 */
class SensitiveDataLogged(config: Config) :
    SecurityRule(config, OwaspCategory.A09, "Do not write sensitive data to logs.") {

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  @Configuration("regular expression matching names of sensitive values")
  private val sensitiveNames: Regex by
      config(
          "(?i).*(password|passwd|pwd|secret|token|apikey|api_key|credential|authorization|" +
              "creditcard|cardnumber|cvv|ssn|privatekey).*",
      ) {
        Regex(it)
      }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (!expression.isLoggerCall(loggerNames)) return
    val leaked =
        expression.argumentExpressions.firstNotNullOfOrNull {
          leakedValue(it) ?: it.leakedRequestData()
        } ?: return
    report(
        expression,
        "The code writes '$leaked' to the log. Omit it. " +
            "Alternatively, log a masked value or only its presence.",
    )
  }

  private fun leakedValue(argument: KtExpression): String? {
    val reference =
        (listOf(argument) + argument.collectDescendantsOfType<KtExpression>())
            .filterIsInstance<KtNameReferenceExpression>()
            .firstOrNull { isSensitive(it.getReferencedName()) && !it.isHarmless(argument) }
    return reference?.getReferencedName()
        ?: argument
            .collectDescendantsOfType<KtCallExpression> { it.readsSensitiveHeader() }
            .firstOrNull()
            ?.text
  }

  private fun isSensitive(name: String): Boolean =
      sensitiveNames.matches(name) && !MASKING.containsMatchIn(name) || name == HEADER_NAMES

  private fun KtCallExpression.readsSensitiveHeader(): Boolean {
    val name = argument(0)?.constantStringValue()
    return calleeName == "getHeaderNames" ||
        calleeName in HEADER_GETTERS && name != null && sensitiveNames.matches(name)
  }

  // `true` if the code uses only metadata of the value, masks the value or only checks it for null.
  private fun KtNameReferenceExpression.isHarmless(root: KtExpression): Boolean =
      isConsumedBySelector() || isMasked(root) || isNullCheckOrCondition()

  private fun KtNameReferenceExpression.isConsumedBySelector(): Boolean {
    var node: PsiElement = this
    var consumed = false
    var parent = node.parent
    while (!consumed && isChainLink(parent, node)) {
      consumed = parent is KtQualifiedExpression && isConsumedBy(parent, node)
      node = parent
      parent = node.parent
    }
    return consumed
  }

  private fun isChainLink(parent: PsiElement, node: PsiElement): Boolean =
      parent is KtQualifiedExpression ||
          parent is KtCallExpression && parent.calleeExpression == node

  private fun isConsumedBy(parent: KtQualifiedExpression, node: PsiElement): Boolean =
      parent.receiverExpression == node && parent.selectorName !in PASS_THROUGH_SELECTORS

  private fun KtNameReferenceExpression.isMasked(root: KtExpression): Boolean =
      parents
          .takeWhile { it !== root.parent }
          .any {
            it is KtCallExpression && MASKING.containsMatchIn(it.calleeName.orEmpty()) ||
                it is KtQualifiedExpression && MASKING.containsMatchIn(it.selectorName.orEmpty())
          }

  private fun KtNameReferenceExpression.isNullCheckOrCondition(): Boolean {
    val comparison = parent as? KtBinaryExpression
    val nullCheck =
        comparison != null &&
            comparison.operationToken in setOf(KtTokens.EQEQ, KtTokens.EXCLEQ) &&
            (comparison.right as? KtConstantExpression)?.text == "null"
    val condition = getParentOfType<KtIfExpression>(strict = true)?.condition
    return nullCheck || condition != null && parents.any { it === condition }
  }

  private companion object {
    const val HEADER_NAMES = "headerNames"
    val MASKING = Regex("(?i)(mask|redact|hash|obfuscat|censor|sanitiz)")
    val PASS_THROUGH_SELECTORS = setOf("toString", "trim", "trimIndent")
    val HEADER_GETTERS = setOf("getHeader", "getHeaders", "header", "getFirst")
  }
}
