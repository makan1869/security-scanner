package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.assignedName
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.isInImport
import nl.makan1869.securityscanner.psi.isNullLiteral
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.isTrueLiteral
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtUserType

/**
 * Reports code that disables TLS certificate or host name validation. The rule reports trust
 * managers with an empty `checkServerTrusted` and host name verifiers that always return `true`. It
 * also reports the "trust everything" helpers of Apache HttpClient and Netty
 * (`NoopHostnameVerifier`, `TrustAllStrategy`, `TrustSelfSignedStrategy`,
 * `InsecureTrustManagerFactory`).
 *
 * The rule also reports Vert.x `trustAll` and `verifyHost` set to the unsafe value, an empty or
 * `null` endpoint identification algorithm, and the system property
 * `jdk.internal.httpclient.disableHostnameVerification`. The rule checks literal values only. See
 * the OWASP Transport Layer Security Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val trustManager = object : X509TrustManager {
 *   override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
 * }
 * val verifier = HostnameVerifier { _, _ -> true }
 * val ssl = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val ssl = SslContextBuilder.forClient().build()
 * val client = OkHttpClient.Builder().sslSocketFactory(factory, trustManager).build()
 * ```
 */
class TrustAllCertificates(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Do not turn off TLS certificate validation.") {

  override fun visitClassOrObject(classOrObject: KtClassOrObject) {
    super.visitClassOrObject(classOrObject)
    val superTypes =
        classOrObject.superTypeListEntries.mapNotNull {
          (it.typeReference?.typeElement as? KtUserType)?.referencedName
        }
    classOrObject.declarations.filterIsInstance<KtNamedFunction>().forEach { function ->
      when {
        function.name == "checkServerTrusted" &&
            superTypes.any { it in TRUST_MANAGERS } &&
            function.hasEmptyBody() ->
            report(
                function,
                "checkServerTrusted is empty, so it accepts every server certificate. " +
                    "Delegate to the default trust manager.",
            )
        function.name == "verify" &&
            "HostnameVerifier" in superTypes &&
            function.returnsOnlyTrue() ->
            report(
                function,
                "This HostnameVerifier accepts every host name. Keep the default verifier.",
            )
      }
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val takesAcceptAllLambda =
        expression.argumentExpressions.any { it is KtLambdaExpression && it.returnsOnlyTrue() }
    if (takesAcceptAllLambda && expression.calleeName in VERIFIER_CALLS) {
      report(expression, "This host name verifier accepts every host name. Keep the default one.")
    }
    unsafeSetting(expression)?.let { report(expression, it) }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val value = expression.right ?: return
    if (isUnsafeValue(expression.assignedName, value)) {
      report(expression, UNSAFE_SETTING_MESSAGE)
    }
  }

  override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
    super.visitSimpleNameExpression(expression)
    if (expression.getReferencedName() in INSECURE_TYPES && !expression.isInImport()) {
      report(
          expression,
          "${expression.getReferencedName()} disables TLS validation. " +
              "Trust a proper certificate chain instead.",
      )
    }
  }

  private fun unsafeSetting(call: KtCallExpression): String? {
    val isUnsafe =
        if (call.isStaticCall("System", "setProperty")) {
          call.argument(0)?.constantStringValue() == DISABLE_HOSTNAME_PROPERTY &&
              call.argument(1)?.constantStringValue() in setOf("", "true")
        } else {
          val property = SETTERS[call.calleeName]
          val argument = call.argument(0)
          property != null && argument != null && isUnsafeValue(property, argument)
        }
    return UNSAFE_SETTING_MESSAGE.takeIf { isUnsafe }
  }

  private fun isUnsafeValue(name: String?, value: KtExpression): Boolean =
      when (name) {
        "trustAll",
        "isTrustAll" -> value.isBooleanLiteral(true)
        "verifyHost",
        "isVerifyHost" -> value.isBooleanLiteral(false)
        "endpointIdentificationAlgorithm" ->
            value.isNullLiteral() || value.constantStringValue() == ""
        else -> false
      }

  private fun KtNamedFunction.hasEmptyBody(): Boolean =
      bodyBlockExpression?.statements?.isEmpty() == true

  private fun KtNamedFunction.returnsOnlyTrue(): Boolean {
    val body = bodyExpression ?: return false
    val statements = bodyBlockExpression?.statements ?: listOf(body)
    val only = statements.singleOrNull()
    return only?.isTrueLiteral() == true ||
        (only as? KtReturnExpression)?.returnedExpression?.isTrueLiteral() == true
  }

  private fun KtLambdaExpression.returnsOnlyTrue(): Boolean =
      bodyExpression?.statements?.singleOrNull()?.isTrueLiteral() == true

  private companion object {
    const val UNSAFE_SETTING_MESSAGE =
        "This setting disables TLS certificate or host name checks. Keep the secure default."

    const val DISABLE_HOSTNAME_PROPERTY = "jdk.internal.httpclient.disableHostnameVerification"

    val SETTERS =
        mapOf(
            "setTrustAll" to "trustAll",
            "setVerifyHost" to "verifyHost",
            "setEndpointIdentificationAlgorithm" to "endpointIdentificationAlgorithm",
        )

    val TRUST_MANAGERS = setOf("X509TrustManager", "X509ExtendedTrustManager")

    val VERIFIER_CALLS =
        setOf(
            "HostnameVerifier",
            "hostnameVerifier",
            "setHostnameVerifier",
            "setDefaultHostnameVerifier",
        )

    val INSECURE_TYPES =
        setOf(
            "NoopHostnameVerifier",
            "ALLOW_ALL_HOSTNAME_VERIFIER",
            "AllowAllHostnameVerifier",
            "InsecureTrustManagerFactory",
            "TrustAllStrategy",
            "TrustSelfSignedStrategy",
        )
  }
}
