package nl.makan1869.securityscanner

/**
 * Marks declarations that are shared between the security-scanner modules but are not a stable API:
 * they can change or disappear in any release.
 */
@RequiresOptIn(
    message = "Internal security-scanner API; it may change without notice.",
    level = RequiresOptIn.Level.ERROR,
)
@Retention(AnnotationRetention.BINARY)
@Target(
    AnnotationTarget.CLASS,
    AnnotationTarget.FUNCTION,
    AnnotationTarget.PROPERTY,
    AnnotationTarget.TYPEALIAS,
)
annotation class InternalSecurityScannerApi
