package nl.makan1869.securityscanner

import java.net.URI

/**
 * The OWASP Top 10 (2025) categories that rules in this rule set map to.
 *
 * @property code the category code, for example `A01:2025`. Descriptions and messages use it as a
 *   prefix.
 * @property title the human-readable category title.
 * @param slug the path segment of the category page on owasp.org.
 */
enum class OwaspCategory(val code: String, val title: String, slug: String) {
  /** Users who act outside their permissions. */
  A01("A01:2025", "Broken Access Control", "A01_2025-Broken_Access_Control"),

  /** Insecure defaults, unnecessary features that are on, or missing hardening. */
  A02("A02:2025", "Security Misconfiguration", "A02_2025-Security_Misconfiguration"),

  /** Compromised or untrusted dependencies, build systems and distribution infrastructure. */
  A03("A03:2025", "Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"),

  /** Weak, missing or misused cryptography. */
  A04("A04:2025", "Cryptographic Failures", "A04_2025-Cryptographic_Failures"),

  /** Untrusted data sent to an interpreter as part of a command or query. */
  A05("A05:2025", "Injection", "A05_2025-Injection"),

  /** Missing or ineffective security controls by design. */
  A06("A06:2025", "Insecure Design", "A06_2025-Insecure_Design"),

  /** Weaknesses in the confirmation of the identity of a user or in the management of sessions. */
  A07("A07:2025", "Authentication Failures", "A07_2025-Authentication_Failures"),

  /**
   * Code and data that the system uses without a check of their integrity, such as unsafe
   * deserialization.
   */
  A08(
      "A08:2025",
      "Software or Data Integrity Failures",
      "A08_2025-Software_or_Data_Integrity_Failures",
  ),

  /** Logging and alerting that is insufficient or reveals too much. */
  A09(
      "A09:2025",
      "Security Logging and Alerting Failures",
      "A09_2025-Security_Logging_and_Alerting_Failures",
  ),

  /** Errors that fail open, leak details, or that the code swallows without a trace. */
  A10(
      "A10:2025",
      "Mishandling of Exceptional Conditions",
      "A10_2025-Mishandling_of_Exceptional_Conditions",
  );

  /** The OWASP documentation page for this category. */
  val url: URI = URI("https://owasp.org/Top10/2025/$slug/")
}
