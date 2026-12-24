package nl.makan1869.securityscanner.architecture

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider

/** Rules that guard the module structure of the security-scanner build itself. */
class ArchitectureProvider : RuleSetProvider {

  override val ruleSetId: RuleSetId = RuleSetId("architecture")

  override fun instance(): RuleSet = RuleSet(ruleSetId, listOf(::ModuleDependency))
}
