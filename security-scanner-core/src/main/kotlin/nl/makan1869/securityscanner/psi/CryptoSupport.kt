package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtExpression

// Logic shared by the core and Spring halves of the hardcoded-secret rules.

/** Default regex for declaration names (and `@Value` placeholder keys) that denote a secret. */
@InternalSecurityScannerApi
const val DEFAULT_SECRET_NAMES: String =
    "(?i).*(password|passwd|pwd|secret|apikey|api_key|accesskey|access_key|privatekey|" +
        "private_key|token|credential|signingkey|jwtkey).*"

/** Default regex for names that look like labels or keys rather than secret values. */
@InternalSecurityScannerApi
const val DEFAULT_IGNORED_NAMES: String =
    "(?i).*(_param|param|_header|header|_field|field|_key_name|keyname|name|claim|attribute|" +
        "prefix|suffix|url|uri|endpoint|path|label|message|regex|pattern|type|encoder|" +
        "expiration|expiry)\$"

private val PLACEHOLDER = Regex("""\\?\$\{.*}""")

/**
 * `true` if [name] matches [secretNames] and does not match [ignoredNames]. That is, it denotes a
 * secret value and not a label such as `PASSWORD_PARAM`.
 */
@InternalSecurityScannerApi
fun isSecretName(name: String, secretNames: Regex, ignoredNames: Regex): Boolean =
    secretNames.matches(name) && !ignoredNames.matches(name)

/**
 * `true` if [value] looks like an actual secret. It is not blank, it has no whitespace (so it is
 * not prose) and it is not a `${...}` placeholder.
 */
@InternalSecurityScannerApi
fun isSecretValue(value: String): Boolean =
    value.isNotBlank() &&
        value.none { it.isWhitespace() } &&
        !PLACEHOLDER.matches(value) &&
        !value.startsWith("\\\$") &&
        !value.startsWith("\$")

/** `true` if the expression is a constant string for which [isSecretValue] holds. */
@InternalSecurityScannerApi
fun KtExpression?.isSecretLiteral(): Boolean =
    this?.constantStringValue()?.let(::isSecretValue) == true
