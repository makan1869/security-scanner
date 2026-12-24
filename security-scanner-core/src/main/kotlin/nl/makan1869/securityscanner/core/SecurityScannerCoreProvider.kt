package nl.makan1869.securityscanner.core

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider
import nl.makan1869.securityscanner.core.accesscontrol.PermissiveCorsHeader
import nl.makan1869.securityscanner.core.accesscontrol.ZipSlip
import nl.makan1869.securityscanner.core.authentication.JwtSignatureNotVerified
import nl.makan1869.securityscanner.core.authentication.JwtWeakClaims
import nl.makan1869.securityscanner.core.authentication.NonConstantTimeComparison
import nl.makan1869.securityscanner.core.authentication.SamlValidationDisabled
import nl.makan1869.securityscanner.core.authentication.SessionNeverExpires
import nl.makan1869.securityscanner.core.cryptography.HardcodedSecret
import nl.makan1869.securityscanner.core.cryptography.InsecureDatabaseConnection
import nl.makan1869.securityscanner.core.cryptography.InsecureRandomForSecurity
import nl.makan1869.securityscanner.core.cryptography.TrustAllCertificates
import nl.makan1869.securityscanner.core.cryptography.WeakCipher
import nl.makan1869.securityscanner.core.cryptography.WeakHashAlgorithm
import nl.makan1869.securityscanner.core.cryptography.WeakKeyDerivation
import nl.makan1869.securityscanner.core.cryptography.WeakKeySize
import nl.makan1869.securityscanner.core.cryptography.WeakTlsConfiguration
import nl.makan1869.securityscanner.core.exceptions.FailOpenSecurityCheck
import nl.makan1869.securityscanner.core.injection.CommandInjection
import nl.makan1869.securityscanner.core.injection.ConstraintViolationTemplateInjection
import nl.makan1869.securityscanner.core.injection.DynamicCodeEvaluation
import nl.makan1869.securityscanner.core.injection.LdapInjection
import nl.makan1869.securityscanner.core.injection.NoSqlInjection
import nl.makan1869.securityscanner.core.injection.ReflectedXss
import nl.makan1869.securityscanner.core.injection.SqlInjection
import nl.makan1869.securityscanner.core.injection.TemplateInjection
import nl.makan1869.securityscanner.core.injection.XPathInjection
import nl.makan1869.securityscanner.core.injection.XxeVulnerableXmlParser
import nl.makan1869.securityscanner.core.integrity.UnsafeDeserialization
import nl.makan1869.securityscanner.core.logging.SensitiveDataLogged
import nl.makan1869.securityscanner.core.misconfiguration.GrpcPlaintextTransport
import nl.makan1869.securityscanner.core.misconfiguration.InsecureCookie
import nl.makan1869.securityscanner.core.supplychain.DynamicDependencyVersion
import nl.makan1869.securityscanner.core.supplychain.InsecureDependencyRepository

/**
 * Detekt rule set with OWASP Top 10 checks for Kotlin / JVM code that does not depend on a
 * framework.
 */
class SecurityScannerCoreProvider : RuleSetProvider {

  override val ruleSetId: RuleSetId = RuleSetId(RULE_SET_ID)

  override fun instance(): RuleSet =
      RuleSet(
          ruleSetId,
          listOf(
              // A01 Broken Access Control
              ::PermissiveCorsHeader,
              ::ZipSlip,
              // A02 Security Misconfiguration
              ::GrpcPlaintextTransport,
              ::InsecureCookie,
              // A03 Software Supply Chain Failures
              ::DynamicDependencyVersion,
              ::InsecureDependencyRepository,
              // A04 Cryptographic Failures
              ::HardcodedSecret,
              ::InsecureDatabaseConnection,
              ::InsecureRandomForSecurity,
              ::TrustAllCertificates,
              ::WeakCipher,
              ::WeakHashAlgorithm,
              ::WeakKeyDerivation,
              ::WeakKeySize,
              ::WeakTlsConfiguration,
              // A05 Injection
              ::CommandInjection,
              ::ConstraintViolationTemplateInjection,
              ::DynamicCodeEvaluation,
              ::LdapInjection,
              ::NoSqlInjection,
              ::ReflectedXss,
              ::SqlInjection,
              ::TemplateInjection,
              ::XPathInjection,
              ::XxeVulnerableXmlParser,
              // A07 Authentication Failures
              ::JwtSignatureNotVerified,
              ::JwtWeakClaims,
              ::NonConstantTimeComparison,
              ::SamlValidationDisabled,
              ::SessionNeverExpires,
              // A08 Software or Data Integrity Failures
              ::UnsafeDeserialization,
              // A09 Security Logging and Alerting Failures
              ::SensitiveDataLogged,
              // A10 Mishandling of Exceptional Conditions
              ::FailOpenSecurityCheck,
          ),
      )

  /** Constants of this rule set. */
  companion object {
    /** The id under which this rule set is configured in `detekt.yml`. */
    const val RULE_SET_ID: String = "security-scanner-core"
  }
}
