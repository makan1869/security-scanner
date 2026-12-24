package nl.makan1869.securityscanner

/**
 * Marks declarations that the security-scanner modules share. These declarations are not a stable
 * API. They can change or go away in any release.
 */
@RequiresOptIn(
    message = "Internal security-scanner API. It may change without notice.",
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
