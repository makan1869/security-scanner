package nl.makan1869.securityscanner

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider
import nl.makan1869.securityscanner.rules.accesscontrol.CorsAllowsAnyOrigin
import nl.makan1869.securityscanner.rules.accesscontrol.CsrfProtectionDisabled
import nl.makan1869.securityscanner.rules.accesscontrol.OpenRedirect
import nl.makan1869.securityscanner.rules.accesscontrol.PathTraversal
import nl.makan1869.securityscanner.rules.accesscontrol.PermitAllOnAnyRequest
import nl.makan1869.securityscanner.rules.authentication.HardcodedInMemoryUser
import nl.makan1869.securityscanner.rules.authentication.HardcodedRememberMeKey
import nl.makan1869.securityscanner.rules.authentication.JwtSignatureNotVerified
import nl.makan1869.securityscanner.rules.authentication.SessionFixationProtectionDisabled
import nl.makan1869.securityscanner.rules.cryptography.HardcodedSecret
import nl.makan1869.securityscanner.rules.cryptography.InsecureRandomForSecurity
import nl.makan1869.securityscanner.rules.cryptography.TrustAllCertificates
import nl.makan1869.securityscanner.rules.cryptography.WeakCipher
import nl.makan1869.securityscanner.rules.cryptography.WeakHashAlgorithm
import nl.makan1869.securityscanner.rules.cryptography.WeakPasswordEncoder
import nl.makan1869.securityscanner.rules.design.MissingRequestBodyValidation
import nl.makan1869.securityscanner.rules.exceptions.ExceptionDetailsExposed
import nl.makan1869.securityscanner.rules.exceptions.FailOpenSecurityCheck
import nl.makan1869.securityscanner.rules.injection.CommandInjection
import nl.makan1869.securityscanner.rules.injection.LdapInjection
import nl.makan1869.securityscanner.rules.injection.ReflectedXss
import nl.makan1869.securityscanner.rules.injection.SpelInjection
import nl.makan1869.securityscanner.rules.injection.SqlInjection
import nl.makan1869.securityscanner.rules.injection.XxeVulnerableXmlParser
import nl.makan1869.securityscanner.rules.integrity.UnsafeDeserialization
import nl.makan1869.securityscanner.rules.logging.LogInjection
import nl.makan1869.securityscanner.rules.logging.SensitiveDataLogged
import nl.makan1869.securityscanner.rules.misconfiguration.ActuatorEndpointsPubliclyExposed
import nl.makan1869.securityscanner.rules.misconfiguration.InsecureCookie
import nl.makan1869.securityscanner.rules.misconfiguration.SecurityHeadersDisabled
import nl.makan1869.securityscanner.rules.misconfiguration.SpringSecurityDebugEnabled
import nl.makan1869.securityscanner.rules.misconfiguration.WebSecurityIgnoring
import nl.makan1869.securityscanner.rules.supplychain.DynamicDependencyVersion
import nl.makan1869.securityscanner.rules.supplychain.InsecureDependencyRepository

/** Detekt rule set that scans Spring / Spring Boot Kotlin code for OWASP Top 10 issues. */
class SecurityScannerProvider : RuleSetProvider {

  override val ruleSetId: RuleSetId = RuleSetId(RULE_SET_ID)

  override fun instance(): RuleSet =
      RuleSet(
          ruleSetId,
          listOf(
              // A01 Broken Access Control
              ::CsrfProtectionDisabled,
              ::PermitAllOnAnyRequest,
              ::CorsAllowsAnyOrigin,
              ::PathTraversal,
              ::OpenRedirect,
              // A02 Security Misconfiguration
              ::SpringSecurityDebugEnabled,
              ::SecurityHeadersDisabled,
              ::WebSecurityIgnoring,
              ::ActuatorEndpointsPubliclyExposed,
              ::InsecureCookie,
              // A03 Software Supply Chain Failures
              ::InsecureDependencyRepository,
              ::DynamicDependencyVersion,
              // A04 Cryptographic Failures
              ::WeakPasswordEncoder,
              ::WeakHashAlgorithm,
              ::WeakCipher,
              ::HardcodedSecret,
              ::TrustAllCertificates,
              ::InsecureRandomForSecurity,
              // A05 Injection
              ::SqlInjection,
              ::SpelInjection,
              ::CommandInjection,
              ::LdapInjection,
              ::XxeVulnerableXmlParser,
              ::ReflectedXss,
              // A06 Insecure Design
              ::MissingRequestBodyValidation,
              // A07 Authentication Failures
              ::JwtSignatureNotVerified,
              ::SessionFixationProtectionDisabled,
              ::HardcodedInMemoryUser,
              ::HardcodedRememberMeKey,
              // A08 Software or Data Integrity Failures
              ::UnsafeDeserialization,
              // A09 Security Logging and Alerting Failures
              ::SensitiveDataLogged,
              ::LogInjection,
              // A10 Mishandling of Exceptional Conditions
              ::ExceptionDetailsExposed,
              ::FailOpenSecurityCheck,
          ),
      )

  /** Constants of this rule set. */
  companion object {
    /** The id under which this rule set is configured in `detekt.yml`. */
    const val RULE_SET_ID: String = "security-scanner"
  }
}
