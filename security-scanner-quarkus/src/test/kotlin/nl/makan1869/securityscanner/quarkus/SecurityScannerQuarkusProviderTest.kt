package nl.makan1869.securityscanner.quarkus

import dev.detekt.api.Config
import nl.makan1869.securityscanner.SecurityRule
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SecurityScannerQuarkusProviderTest {

  private val ruleSet = SecurityScannerQuarkusProvider().instance()

  private val configuredRuleNames: Set<String> by lazy {
    val yaml =
        checkNotNull(javaClass.getResource("/config/config.yml")) { "config/config.yml is missing" }
            .readText()
    check(yaml.startsWith("${SecurityScannerQuarkusProvider.RULE_SET_ID}:")) {
      "config/config.yml must start with the rule set id"
    }
    RULE_ENTRY.findAll(yaml).map { it.groupValues[1] }.toSet()
  }

  @Test
  fun `uses the security-scanner-quarkus rule set id`() {
    assertThat(ruleSet.id.value).isEqualTo("security-scanner-quarkus")
  }

  @Test
  fun `every rule is listed in the default config`() {
    assertThat(configuredRuleNames)
        .containsExactlyInAnyOrderElementsOf(ruleSet.rules.keys.map { it.value })
  }

  @Test
  fun `every rule is a security rule named after its class`() {
    ruleSet.rules.forEach { (name, factory) ->
      val rule = factory(Config.empty)
      assertThat(rule).isInstanceOf(SecurityRule::class.java)
      assertThat(rule.ruleName).isEqualTo(name)
      assertThat(rule.javaClass.simpleName).isEqualTo(name.value)
      assertThat(rule.description).startsWith("[${(rule as SecurityRule).category.code}] ")
    }
  }

  private companion object {
    /** A rule entry: a key indented by exactly two spaces below the rule set id. */
    val RULE_ENTRY = Regex("""^ {2}([A-Z]\w+):\s*$""", RegexOption.MULTILINE)
  }
}
