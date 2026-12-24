package nl.makan1869.securityscanner.spring

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider
import nl.makan1869.securityscanner.spring.accesscontrol.CorsAllowsAnyOrigin
import nl.makan1869.securityscanner.spring.accesscontrol.CsrfProtectionDisabled
import nl.makan1869.securityscanner.spring.accesscontrol.InsecureOAuth2RedirectUri
import nl.makan1869.securityscanner.spring.accesscontrol.OpenRedirect
import nl.makan1869.securityscanner.spring.accesscontrol.PathTraversal
import nl.makan1869.securityscanner.spring.accesscontrol.PermitAllOnAnyRequest
import nl.makan1869.securityscanner.spring.accesscontrol.PermitAllOnMutatingHandler
import nl.makan1869.securityscanner.spring.accesscontrol.ServerSideRequestForgery
import nl.makan1869.securityscanner.spring.accesscontrol.ShellCommandWithoutAvailability
import nl.makan1869.securityscanner.spring.accesscontrol.UnprotectedRepositoryRestResource
import nl.makan1869.securityscanner.spring.authentication.DeprecatedOAuth2Grant
import nl.makan1869.securityscanner.spring.authentication.HardcodedInMemoryUser
import nl.makan1869.securityscanner.spring.authentication.HardcodedRememberMeKey
import nl.makan1869.securityscanner.spring.authentication.InsecureSessionConfiguration
import nl.makan1869.securityscanner.spring.authentication.SessionFixationProtectionDisabled
import nl.makan1869.securityscanner.spring.authentication.UserEnumerationEnabled
import nl.makan1869.securityscanner.spring.cryptography.HardcodedSecret
import nl.makan1869.securityscanner.spring.cryptography.WeakCipher
import nl.makan1869.securityscanner.spring.cryptography.WeakHashAlgorithm
import nl.makan1869.securityscanner.spring.cryptography.WeakPasswordEncoder
import nl.makan1869.securityscanner.spring.design.MissingRequestBodyValidation
import nl.makan1869.securityscanner.spring.exceptions.ExceptionDetailsExposed
import nl.makan1869.securityscanner.spring.exceptions.FailOpenSecurityCheck
import nl.makan1869.securityscanner.spring.injection.LdapInjection
import nl.makan1869.securityscanner.spring.injection.NoSqlInjection
import nl.makan1869.securityscanner.spring.injection.RedisScriptInjection
import nl.makan1869.securityscanner.spring.injection.ReflectedXss
import nl.makan1869.securityscanner.spring.injection.RegexInjection
import nl.makan1869.securityscanner.spring.injection.SpelInjection
import nl.makan1869.securityscanner.spring.injection.SqlInjection
import nl.makan1869.securityscanner.spring.injection.UnsafeJpaSort
import nl.makan1869.securityscanner.spring.injection.ViewNameInjection
import nl.makan1869.securityscanner.spring.integrity.MassAssignment
import nl.makan1869.securityscanner.spring.integrity.UnsafeDeserialization
import nl.makan1869.securityscanner.spring.logging.LogInjection
import nl.makan1869.securityscanner.spring.misconfiguration.ActuatorEndpointsPubliclyExposed
import nl.makan1869.securityscanner.spring.misconfiguration.InsecureCookie
import nl.makan1869.securityscanner.spring.misconfiguration.SecurityHeadersDisabled
import nl.makan1869.securityscanner.spring.misconfiguration.SpringSecurityDebugEnabled
import nl.makan1869.securityscanner.spring.misconfiguration.WeakSecurityHeaderValue
import nl.makan1869.securityscanner.spring.misconfiguration.WebSecurityIgnoring

/**
 * Detekt rule set with OWASP Top 10 checks for Spring Framework, Spring Boot and Spring Security
 * code.
 */
class SecurityScannerSpringProvider : RuleSetProvider {

  override val ruleSetId: RuleSetId = RuleSetId(RULE_SET_ID)

  override fun instance(): RuleSet =
      RuleSet(
          ruleSetId,
          listOf(
              // A01 Broken Access Control
              ::CorsAllowsAnyOrigin,
              ::CsrfProtectionDisabled,
              ::InsecureOAuth2RedirectUri,
              ::OpenRedirect,
              ::PathTraversal,
              ::PermitAllOnAnyRequest,
              ::PermitAllOnMutatingHandler,
              ::ServerSideRequestForgery,
              ::ShellCommandWithoutAvailability,
              ::UnprotectedRepositoryRestResource,
              // A02 Security Misconfiguration
              ::ActuatorEndpointsPubliclyExposed,
              ::InsecureCookie,
              ::SecurityHeadersDisabled,
              ::SpringSecurityDebugEnabled,
              ::WeakSecurityHeaderValue,
              ::WebSecurityIgnoring,
              // A04 Cryptographic Failures
              ::HardcodedSecret,
              ::WeakCipher,
              ::WeakHashAlgorithm,
              ::WeakPasswordEncoder,
              // A05 Injection
              ::LdapInjection,
              ::NoSqlInjection,
              ::RedisScriptInjection,
              ::ReflectedXss,
              ::RegexInjection,
              ::SpelInjection,
              ::SqlInjection,
              ::UnsafeJpaSort,
              ::ViewNameInjection,
              // A06 Insecure Design
              ::MissingRequestBodyValidation,
              // A07 Authentication Failures
              ::DeprecatedOAuth2Grant,
              ::HardcodedInMemoryUser,
              ::HardcodedRememberMeKey,
              ::InsecureSessionConfiguration,
              ::SessionFixationProtectionDisabled,
              ::UserEnumerationEnabled,
              // A08 Software or Data Integrity Failures
              ::MassAssignment,
              ::UnsafeDeserialization,
              // A09 Security Logging and Alerting Failures
              ::LogInjection,
              // A10 Mishandling of Exceptional Conditions
              ::ExceptionDetailsExposed,
              ::FailOpenSecurityCheck,
          ),
      )

  /** Constants of this rule set. */
  companion object {
    /** The id under which this rule set is configured in `detekt.yml`. */
    const val RULE_SET_ID: String = "security-scanner-spring"
  }
}
