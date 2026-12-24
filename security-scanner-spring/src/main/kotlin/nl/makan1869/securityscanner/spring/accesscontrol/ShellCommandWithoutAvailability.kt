package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findAnnotation
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.spring.isShellCommand
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val METHOD_SECURITY_ANNOTATIONS = setOf("PreAuthorize", "Secured", "RolesAllowed")
private val NAME_ATTRIBUTES = setOf("key", "command", "name", "value")
private val CAMEL_CASE_BOUNDARY = Regex("([a-z0-9])([A-Z])")

// The verb must be the whole name or be followed by a word boundary (camelCase, ' ', '-', '_'). So
// `addUser`, `add-user` and `delete` match, but `address` and `settings` do not.
private const val DEFAULT_COMMAND_NAMES =
    "(?i:delete|remove|drop|purge|truncate|create|add|update|set|reset|grant|revoke|disable|" +
        "enable|shutdown|stop|restart|exec|run|deploy|import|migrate)([A-Z_ -].*)?"

/**
 * Reports Spring Shell commands (`@ShellMethod` or `@Command`) that have no availability or
 * authorization check. Their name shows a state-changing or privileged operation (`delete...`,
 * `shutdown`, `grant...`). Anyone who can open the shell can run such a command. The risk is
 * highest when the shell is reachable remotely, for example over SSH. Guard the command with an
 * availability provider (`@ShellMethodAvailability`, a `<command>Availability` method,
 * `availabilityProvider`, `@CommandAvailability`) that checks the current user. Alternatively, use
 * method security (`@PreAuthorize`, `@Secured`, `@RolesAllowed`).
 *
 * For a local-only admin tool, access to the shell is already access to the machine. In that case,
 * turn the rule off with `active: false` or narrow `commandNames`.
 *
 * Noncompliant:
 * ```kotlin
 * @ShellComponent
 * class UserCommands {
 *   @ShellMethod("Delete a user")
 *   fun deleteUser(name: String) = users.remove(name)
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @ShellComponent
 * class UserCommands {
 *   @ShellMethod("Delete a user")
 *   fun deleteUser(name: String) = users.remove(name)
 *
 *   fun deleteUserAvailability(): Availability =
 *       if (session.isAdmin) Availability.available() else Availability.unavailable("admins only")
 * }
 * ```
 */
class ShellCommandWithoutAvailability(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Give privileged Spring Shell commands an availability or authorization check.",
    ) {

  @Configuration(
      "regular expression matching the names of commands that change state or are privileged",
  )
  private val commandNames: Regex by config(DEFAULT_COMMAND_NAMES) { Regex(it) }

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    val names = if (function.isShellCommand()) function.commandNames() else emptyList()
    val owner = function.getParentOfType<KtClassOrObject>(strict = true)
    if (names.any { commandNames.matches(it) } && !function.isGuarded(names, owner)) {
      report(
          function,
          "Command '${names.first()}' can be run by anyone with shell access. Guard it with an " +
              "availability provider (@ShellMethodAvailability, @CommandAvailability) or " +
              "method security (@PreAuthorize, @Secured, @RolesAllowed).",
      )
    }
  }

  // The method name followed by the names given in the annotation. For @ShellMethod the `value` is
  // a help text, so only `key` names the command there.
  private fun KtNamedFunction.commandNames(): List<String> {
    val declared =
        annotationEntries
            .filter { it.shortName?.asString() in SHELL_ANNOTATION_NAMES }
            .flatMap { entry ->
              entry.valueArguments.filter { argument ->
                val name = argument.getArgumentName()?.asName?.asString()
                if (entry.shortName?.asString() == SHELL_METHOD) {
                  name == "key"
                } else {
                  name == null || name in NAME_ATTRIBUTES
                }
              }
            }
            .mapNotNull { it.getArgumentExpression() }
            .flatMap { it.stringLiterals() }
    return listOfNotNull(name) + declared
  }

  private fun KtNamedFunction.isGuarded(names: List<String>, owner: KtClassOrObject?): Boolean =
      hasAnnotation("CommandAvailability") ||
          owner?.hasAnnotation("CommandAvailability") == true ||
          hasProviderAttribute() ||
          hasMethodSecurity(owner) ||
          owner != null && owner.hasAvailability(this, names)

  private fun KtNamedFunction.hasProviderAttribute(): Boolean =
      findAnnotation(SHELL_METHOD)?.valueArguments?.any {
        it.getArgumentName()?.asName?.asString() == "availabilityProvider" &&
            it.getArgumentExpression()?.stringLiterals()?.any { name -> name.isNotBlank() } == true
      } == true

  private fun KtNamedFunction.hasMethodSecurity(owner: KtClassOrObject?): Boolean =
      hasAnnotation(*METHOD_SECURITY_ANNOTATIONS.toTypedArray()) ||
          owner?.hasAnnotation(*METHOD_SECURITY_ANNOTATIONS.toTypedArray()) == true

  private fun KtClassOrObject.hasAvailability(
      command: KtNamedFunction,
      names: List<String>,
  ): Boolean {
    val methods = declarations.filterIsInstance<KtNamedFunction>()
    if (methods.any { it.name == "${command.name}Availability" }) return true
    val commandNames = names.flatMap { listOf(it, it.toKebab()) }.toSet()
    return methods
        .mapNotNull { it.findAnnotation("ShellMethodAvailability") }
        .flatMap { entry -> entry.valueArguments.mapNotNull { it.getArgumentExpression() } }
        .flatMap { it.stringLiterals() }
        .any { it == "*" || it in commandNames }
  }

  private fun KtExpression.stringLiterals(): List<String> =
      (listOf(this) + collectDescendantsOfType<KtExpression>())
          .filterIsInstance<KtStringTemplateExpression>()
          .mapNotNull { it.constantStringValue() }

  private fun String.toKebab(): String = replace(CAMEL_CASE_BOUNDARY, "$1-$2").lowercase()

  private companion object {
    const val SHELL_METHOD = "ShellMethod"
    val SHELL_ANNOTATION_NAMES = setOf(SHELL_METHOD, "Command")
  }
}
