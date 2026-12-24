package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.importsFrom
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports SAML settings that turn off validation. In files that import `com.onelogin.saml2`, the
 * rule reports `setStrict(false)`, `setWantAssertionsSigned(false)` and
 * `setWantMessagesSigned(false)`, and the matching property assignments. In files that import
 * `org.opensaml`, it reports `setSignatureRequired(false)`. Without these checks, an attacker can
 * forge SAML responses and sign in as any user. Read the OWASP SAML Security Cheat Sheet. Keep
 * strict mode on and require signed assertions and messages.
 *
 * Noncompliant:
 * ```kotlin
 * settings.setStrict(false)
 * settings.isWantAssertionsSigned = false
 * ```
 *
 * Compliant:
 * ```kotlin
 * settings.setStrict(true)
 * settings.isWantAssertionsSigned = true
 * ```
 */
class SamlValidationDisabled(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "SAML signature and strict validation should stay enabled.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val argument = expression.argumentExpressions.singleOrNull() ?: return
    if (argument.isBooleanLiteral(false) && isDisabling(expression, name)) {
      reportDisabled(expression, name)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val name =
        when (val left = expression.left) {
          is KtNameReferenceExpression -> left.getReferencedName()
          is KtDotQualifiedExpression -> left.selectorName
          else -> null
        } ?: return
    if (expression.right?.isBooleanLiteral(false) == true && isDisabling(expression, name)) {
      reportDisabled(expression, name)
    }
  }

  private fun isDisabling(element: KtElement, name: String): Boolean {
    val file = element.containingKtFile
    val normalized = name.removePrefix("set").removePrefix("is").replaceFirstChar { it.lowercase() }
    return when (normalized) {
      "strict",
      "wantAssertionsSigned",
      "wantMessagesSigned" -> file.importsFrom("com.onelogin.saml2")
      "signatureRequired" -> file.importsFrom("org.opensaml")
      else -> false
    }
  }

  private fun reportDisabled(element: KtElement, name: String) {
    report(
        element,
        "$name turns off SAML validation. Keep strict mode on and require signed " +
            "assertions and messages.",
    )
  }
}
