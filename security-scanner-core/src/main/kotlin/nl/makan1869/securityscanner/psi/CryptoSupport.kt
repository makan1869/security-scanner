package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtAnnotation
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallableDeclaration
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtModifierList
import org.jetbrains.kotlin.psi.KtNullableType
import org.jetbrains.kotlin.psi.KtTypeElement
import org.jetbrains.kotlin.psi.KtUserType

// Logic shared by the core, Spring and Quarkus versions of the hardcoded-secret rules.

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
        "expiration|expiry|" +
        // These words must start a word, so `count` does not match `ACCOUNT` or `serviceAccount`.
        "(?:^|[._-]|(?<=(?-i:[a-z0-9]))(?=(?-i:[A-Z])))" +
        "(?:reason|limit|count|length|size|timeout|ttl))\$"

private val PLACEHOLDER = Regex("""\\?\$\{.*}""")

private val NON_SECRET_TYPES =
    setOf(
        "Boolean",
        "Byte",
        "Short",
        "Int",
        "Integer",
        "Long",
        "Float",
        "Double",
        "UByte",
        "UShort",
        "UInt",
        "ULong",
        "Char",
        "Character",
        "Number",
        "BigDecimal",
        "BigInteger",
        "BooleanArray",
        "ShortArray",
        "IntArray",
        "LongArray",
        "FloatArray",
        "DoubleArray",
        "OptionalInt",
        "OptionalLong",
        "OptionalDouble",
        "Duration",
        "Period",
        "DataSize",
        "TimeUnit",
        "ChronoUnit",
    )

// Containers that cannot hold a secret when their type arguments cannot hold one.
private val CONTAINER_TYPES =
    setOf("Optional", "Array", "List", "MutableList", "Set", "MutableSet", "Collection", "Iterable")

// Key segments that name no content. The segment before them tells what the value is.
private val VALUE_SEGMENTS = setOf("key", "value")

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

/**
 * `true` if the dotted configuration [key] denotes a secret. The last segment of the key decides,
 * so `app.webhook.secret.verify` is not a secret. The other segments only group the properties. If
 * the last segment is `key` or `value`, the segment before it also counts. Thus `jwt.secret.key`
 * and `aws.secret.access.key` denote secrets.
 */
@InternalSecurityScannerApi
fun isSecretConfigKey(key: String, secretNames: Regex, ignoredNames: Regex): Boolean {
  val last = key.substringAfterLast('.')
  val parent = key.substringBeforeLast('.', "").substringAfterLast('.')
  return isSecretName(last, secretNames, ignoredNames) ||
      parent.isNotEmpty() &&
          last.lowercase() in VALUE_SEGMENTS &&
          secretNames.matches(parent + last) &&
          !ignoredNames.matches(parent)
}

/**
 * `true` if the annotation is on a parameter, property or function with a declared type that cannot
 * hold a secret, for example `Int`, `Boolean`, `Duration` or `Optional<Duration>`.
 */
@InternalSecurityScannerApi
fun KtAnnotationEntry.annotatesNonSecretType(): Boolean {
  val modifierList =
      parent as? KtModifierList ?: (parent as? KtAnnotation)?.parent as? KtModifierList
  val declaration = modifierList?.parent as? KtCallableDeclaration ?: return false
  return declaration.typeReference?.typeElement.isNonSecretType()
}

private fun KtTypeElement?.isNonSecretType(): Boolean {
  val type = (this as? KtNullableType)?.innerType ?: this
  val name = (type as? KtUserType)?.referencedName ?: return false
  val arguments = type.typeArguments
  return name in NON_SECRET_TYPES ||
      name in CONTAINER_TYPES &&
          arguments.isNotEmpty() &&
          arguments.all { it.typeReference?.typeElement.isNonSecretType() }
}
