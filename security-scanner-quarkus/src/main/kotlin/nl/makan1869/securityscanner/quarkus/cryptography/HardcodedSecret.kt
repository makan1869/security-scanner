package nl.makan1869.securityscanner.quarkus.cryptography

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_IGNORED_NAMES
import nl.makan1869.securityscanner.psi.DEFAULT_SECRET_NAMES
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findAnnotation
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isSecretLiteral
import nl.makan1869.securityscanner.psi.isSecretName
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedDeclaration
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports secrets committed as configuration defaults in Quarkus code: a MicroProfile Config
 * `@ConfigProperty(name = "...", defaultValue = "literal")` and a SmallRye
 * `@WithDefault("literal")` on a member of a `@ConfigMapping` interface, when the property is named
 * like a secret (password, token, api key...). Anyone with the source, or any deployment that
 * forgets to set the property, gets the default. Only these annotation defaults are reported;
 * secret-named declarations initialised with a literal are left to the core `HardcodedSecret` rule.
 * The secret value is never included in the message.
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
 * ```
 */
class HardcodedSecret(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "Secrets must not be hardcoded in source code.") {

  @Configuration("Property names that denote a secret.")
  private val secretNamePattern: Regex by config(DEFAULT_SECRET_NAMES) { Regex(it) }

  @Configuration("Names that look like labels or keys rather than secret values; never reported.")
  private val ignoredNamePattern: Regex by config(DEFAULT_IGNORED_NAMES) { Regex(it) }

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    val (key, default) = annotationEntry.keyAndDefault() ?: return
    if (
        key != null &&
            default.isSecretLiteral() &&
            isSecretName(key, secretNamePattern, ignoredNamePattern)
    ) {
      report(
          annotationEntry,
          "A secret property is given a literal default value; remove the default and " +
              "provide the secret from the environment or a secret store.",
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
