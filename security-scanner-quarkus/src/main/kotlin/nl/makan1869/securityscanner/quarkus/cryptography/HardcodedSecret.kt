package nl.makan1869.securityscanner.quarkus.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_IGNORED_NAMES
import nl.makan1869.securityscanner.psi.DEFAULT_SECRET_NAMES
import nl.makan1869.securityscanner.psi.annotatesNonSecretType
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findAnnotation
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isSecretConfigKey
import nl.makan1869.securityscanner.psi.isSecretLiteral
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedDeclaration
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports secrets that the code commits as configuration defaults in Quarkus. The rule reports a
 * MicroProfile Config `@ConfigProperty(name = "...", defaultValue = "literal")`. It also reports a
 * SmallRye `@WithDefault("literal")` on a member of a `@ConfigMapping` interface. The rule reports
 * them when the property has a name like a secret (password, token, api key...). Anyone with the
 * source gets the default. A deployment that forgets to set the property also gets the default.
 *
 * The rule reports only these annotation defaults. The core `HardcodedSecret` rule covers
 * secret-named declarations that a literal initializes. The message never contains the secret
 * value.
 *
 * The last segment of a property name decides if the name denotes a secret. In
 * `app.webhook.secret.verify`, the last segment is `verify`, so the rule does not report it. If the
 * last segment is `key` or `value`, the segment before it also counts. The rule does not report a
 * default for a declaration with a type that cannot hold a secret, for example `Int` or `Duration`.
 *
 * Noncompliant:
 * ```kotlin
 * @ConfigProperty(name = "app.jwt.secret", defaultValue = "changeme")
 * lateinit var jwtSecret: String
 *
 * @ConfigMapping(prefix = "app")
 * interface AppConfig {
 *   @WithDefault("admin123")
 *   fun adminPassword(): String
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @ConfigProperty(name = "app.jwt.secret")
 * lateinit var jwtSecret: String
 *
 * @ConfigProperty(name = "app.llm.max-tokens", defaultValue = "4096")
 * var maxTokens: Int = 0
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Do not hardcode secrets in source code.") {

  @Configuration("Property names that denote a secret.")
  private val secretNamePattern: Regex by config(DEFAULT_SECRET_NAMES) { Regex(it) }

  @Configuration(
      "Names that look like labels or keys and not like secret values. They are never reported.",
  )
  private val ignoredNamePattern: Regex by config(DEFAULT_IGNORED_NAMES) { Regex(it) }

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    val (key, default) = annotationEntry.keyAndDefault() ?: return
    if (key == null || !default.isSecretLiteral()) return
    if (
        isSecretConfigKey(key, secretNamePattern, ignoredNamePattern) &&
            !annotationEntry.annotatesNonSecretType()
    ) {
      report(
          annotationEntry,
          "The code gives a secret property a literal default value. Remove the default. " +
              "Provide the secret from the environment or a secret store.",
      )
    }
  }

  private fun KtAnnotationEntry.keyAndDefault(): Pair<String?, KtExpression?>? =
      when (shortName?.asString()) {
        "ConfigProperty" ->
            (argument("name")?.constantStringValue() ?: owner()) to argument("defaultValue")
        "WithDefault" -> mappingMemberKey() to argument("value")
        else -> null
      }

  private fun KtAnnotationEntry.owner(): String? = getParentOfType<KtNamedDeclaration>(true)?.name

  // The key of a @ConfigMapping member: its @WithName value, or the member name.
  private fun KtAnnotationEntry.mappingMemberKey(): String? {
    val member = getParentOfType<KtNamedDeclaration>(true)
    val inMapping =
        member?.parents?.filterIsInstance<KtClassOrObject>()?.any {
          it.hasAnnotation("ConfigMapping")
        }
    return if (inMapping == true) {
      member.findAnnotation("WithName")?.argument("value")?.constantStringValue() ?: member.name
    } else {
      null
    }
  }
}
