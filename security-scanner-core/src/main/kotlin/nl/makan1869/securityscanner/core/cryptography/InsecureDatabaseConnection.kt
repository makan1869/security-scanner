package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Reports JDBC and MongoDB connection URLs that turn off TLS or certificate checks. Examples are
 * `sslmode=disable`, `useSSL=false`, `encrypt=false` and `trustServerCertificate=true`. Without
 * TLS, an attacker on the network can read or change the data. The rule examines string literals
 * that start with `jdbc:`, `mongodb:` or `mongodb+srv:`. It skips `localhost`, `127.0.0.1`, H2,
 * HSQLDB and Derby URLs. It also reports a string literal as the password in
 * `DriverManager.getConnection(url, user, "...")`. The rule never prints the URL or the password.
 * Use TLS with certificate checks. Read the password from the environment or a secret store. See
 * the OWASP Database Security Cheat Sheet and Transport Layer Security Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val url = "jdbc:postgresql://db.example.com/app?sslmode=disable"
 * val connection = DriverManager.getConnection(url, "app", "literal-password")
 * ```
 *
 * Compliant:
 * ```kotlin
 * val url = "jdbc:postgresql://db.example.com/app?sslmode=verify-full"
 * val connection = DriverManager.getConnection(url, "app", System.getenv("DB_PASSWORD"))
 * ```
 */
class InsecureDatabaseConnection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Database connections must use TLS and must not contain hardcoded passwords.",
    ) {

  override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
    super.visitStringTemplateExpression(expression)
    if (!expression.isPartOfConcatenation()) check(expression, expression.literalText())
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken == KtTokens.PLUS && !expression.isPartOfConcatenation()) {
      check(expression, expression.collectLiteralText())
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName != "getConnection" || expression.receiverName != "DriverManager") {
      return
    }
    val password = expression.argument(2)?.constantStringValue()
    if (!password.isNullOrEmpty()) {
      report(
          expression,
          "The database password is a string literal. Read it from the environment or a " +
              "secret store.",
      )
    }
  }

  private fun check(element: KtExpression, text: String) {
    val lower = text.trim().lowercase()
    if (PREFIXES.none { lower.startsWith(it) } || LOCAL_MARKERS.any { it in lower }) return
    val setting = INSECURE_SETTING.find(lower)?.groupValues?.get(1) ?: return
    report(
        element,
        "The connection URL sets '$setting'. Use TLS and verify the server certificate.",
    )
  }

  private fun KtExpression.isPartOfConcatenation(): Boolean =
      (parent as? KtBinaryExpression)?.operationToken == KtTokens.PLUS

  private fun KtStringTemplateExpression.literalText(): String =
      entries.filterIsInstance<KtLiteralStringTemplateEntry>().joinToString("") { it.text }

  private fun KtExpression.collectLiteralText(): String =
      when (this) {
        is KtStringTemplateExpression -> literalText()
        is KtBinaryExpression ->
            if (operationToken == KtTokens.PLUS) {
              left?.collectLiteralText().orEmpty() + right?.collectLiteralText().orEmpty()
            } else {
              ""
            }
        else -> ""
      }

  private companion object {
    val PREFIXES = listOf("jdbc:", "mongodb:", "mongodb+srv:")
    val LOCAL_MARKERS =
        listOf("localhost", "127.0.0.1", "[::1]", "jdbc:h2:", "jdbc:hsqldb:", "jdbc:derby:")
    val INSECURE_SETTING =
        Regex(
            "[?&;,]((?:sslmode=(?:disable|allow)|usessl=false|requiressl=false|encrypt=false|" +
                "trustservercertificate=true|ssl=false|tls=false|tlsinsecure=true|" +
                "tlsallowinvalidcertificates=true|verifyservercertificate=false))(?![\\w-])",
        )
  }
}
