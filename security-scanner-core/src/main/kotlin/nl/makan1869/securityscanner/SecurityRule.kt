package nl.makan1869.securityscanner

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.Rule
import org.jetbrains.kotlin.psi.KtElement

/**
 * Base class for all rules in this rule set. It ties a rule to an [OwaspCategory]. The category
 * prefixes the description and each reported message. It also gives the documentation URL.
 *
 * @param config the rule configuration.
 * @property category the OWASP Top 10 category this rule detects issues for.
 * @param description what the rule detects, without the category prefix.
 */
abstract class SecurityRule(
    config: Config,
    val category: OwaspCategory,
    description: String,
) : Rule(config, "[${category.code}] $description", category.url) {

  /** Reports [element] with a message prefixed by the OWASP category code. */
  protected fun report(element: KtElement, message: String) {
    report(Finding(Entity.from(element), "[${category.code}] $message"))
  }
}
