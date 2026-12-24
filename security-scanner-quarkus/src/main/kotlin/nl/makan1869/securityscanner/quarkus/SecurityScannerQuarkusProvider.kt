package nl.makan1869.securityscanner.quarkus

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider
import nl.makan1869.securityscanner.quarkus.accesscontrol.OpenRedirect
import nl.makan1869.securityscanner.quarkus.accesscontrol.PathTraversal
import nl.makan1869.securityscanner.quarkus.accesscontrol.ServerSideRequestForgery
import nl.makan1869.securityscanner.quarkus.accesscontrol.UnsecuredMutatingEndpoint
import nl.makan1869.securityscanner.quarkus.cryptography.HardcodedSecret
import nl.makan1869.securityscanner.quarkus.cryptography.WeakPasswordStorage
import nl.makan1869.securityscanner.quarkus.design.MissingRequestBodyValidation
import nl.makan1869.securityscanner.quarkus.exceptions.ExceptionDetailsExposed
import nl.makan1869.securityscanner.quarkus.injection.QuteTemplateInjection
import nl.makan1869.securityscanner.quarkus.injection.ReflectedXss
import nl.makan1869.securityscanner.quarkus.injection.RegexInjection
import nl.makan1869.securityscanner.quarkus.injection.SqlInjection
import nl.makan1869.securityscanner.quarkus.logging.LogInjection
import nl.makan1869.securityscanner.quarkus.misconfiguration.TestSecurityInProductionCode

/** Detekt rule set with OWASP Top 10 checks for Quarkus code. */
class SecurityScannerQuarkusProvider : RuleSetProvider {

  override val ruleSetId: RuleSetId = RuleSetId(RULE_SET_ID)

  override fun instance(): RuleSet =
      RuleSet(
          ruleSetId,
          listOf(
              // A01 Broken Access Control
              ::OpenRedirect,
              ::PathTraversal,
              ::ServerSideRequestForgery,
              ::UnsecuredMutatingEndpoint,
              // A02 Security Misconfiguration
              ::TestSecurityInProductionCode,
              // A04 Cryptographic Failures
              ::HardcodedSecret,
              ::WeakPasswordStorage,
              // A05 Injection
              ::QuteTemplateInjection,
              ::ReflectedXss,
              ::RegexInjection,
              ::SqlInjection,
              // A06 Insecure Design
              ::MissingRequestBodyValidation,
              // A09 Security Logging and Alerting Failures
              ::LogInjection,
              // A10 Mishandling of Exceptional Conditions
              ::ExceptionDetailsExposed,
          ),
      )

  /** Constants of this rule set. */
  companion object {
    /** The id under which this rule set is configured in `detekt.yml`. */
    const val RULE_SET_ID: String = "security-scanner-quarkus"
  }
}
