package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantNames
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.isConstantLike
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
import org.jetbrains.kotlin.psi.KtStringTemplateExpression

/**
 * Reports OS commands that the code builds from non-constant values. The rule examines
 * `Runtime.exec`, `ProcessBuilder(...)` and `ProcessBuilder.command(...)`. When the file imports
 * `org.apache.commons.exec`, it also examines `CommandLine.parse(...)`. When the file imports
 * `org.zeroturnaround.exec`, it also examines `ProcessExecutor().command(...)` and
 * `commandSplit(...)`. A shell (`sh -c`, `cmd /c`) with a non-constant argument gets a stronger
 * message.
 *
 * Commands that only use constant strings are safe. `CommandLine("x").addArgument(...)` is safe. Do
 * not pass input to a shell. See the OWASP OS Command Injection Defense cheat sheet.
 *
 * Noncompliant:
 * ```kotlin
 * Runtime.getRuntime().exec("ls $dir")
 * ProcessBuilder("sh", "-c", "ping $host")
 * CommandLine.parse("ping $host")
 * ```
 *
 * Compliant:
 * ```kotlin
 * Runtime.getRuntime().exec(arrayOf("ls", "-l"))
 * ProcessBuilder("ping", "-c", "1", "localhost")
 * CommandLine("ping").addArgument("localhost")
 * ```
 */
class CommandInjection(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Do not build OS commands from input.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val arguments = commandArguments(expression)
    if (arguments.isEmpty()) return
    val constants = expression.constantNames()
    if (arguments.all { it.isConstantLike(constants) }) return
    val message =
        if (arguments.any { it.isShellToken() }) {
          "The code invokes a shell with a non-constant argument. This allows command injection. " +
              "Do not use a shell. Pass a fixed program with validated arguments."
        } else {
          "OS command contains a non-constant argument. This allows command injection. " +
              "Validate the value against an allow-list. Pass arguments as separate elements."
        }
    report(expression, message)
  }

  private fun commandArguments(call: KtCallExpression): List<KtExpression> =
      when {
        call.calleeName == "exec" && call.isOnRuntime() ->
            listOfNotNull(call.argument(0, COMMAND)).flatMap(::flatten)
        call.calleeName == "ProcessBuilder" || call.isCommandOnBuilder() ->
            call.argumentExpressions.flatMap(::flatten)
        call.calleeName == "parse" && call.isCommonsExecParse() ->
            listOfNotNull(call.argument(0)).flatMap(::flatten)
        call.calleeName in ZT_EXEC_METHODS && call.importsAny("org.zeroturnaround.exec") ->
            call.argumentExpressions.flatMap(::flatten)
        else -> emptyList()
      }

  private fun KtCallExpression.isCommonsExecParse(): Boolean =
      receiverName == "CommandLine" && importsAny("org.apache.commons.exec")

  private fun KtCallExpression.isOnRuntime(): Boolean =
      receiverName?.lowercase() in RUNTIME_RECEIVERS

  private fun KtCallExpression.isCommandOnBuilder(): Boolean {
    val receiver = receiverName?.lowercase() ?: return false
    return calleeName == "command" && ("builder" in receiver || "process" in receiver)
  }

  private fun flatten(argument: KtExpression): List<KtExpression> {
    val expression = argument.resolveLocalValue()
    return if (expression is KtCallExpression && expression.calleeName in LIST_FACTORIES) {
      expression.argumentExpressions.flatMap(::flatten)
    } else {
      listOf(expression)
    }
  }

  private fun KtExpression.isShellToken(): Boolean {
    val template = unwrapParentheses() as? KtStringTemplateExpression
    val first = template?.entries?.firstOrNull() as? KtLiteralStringTemplateEntry
    return first != null && first.text.trim().substringBefore(' ') in SHELL_TOKENS
  }

  private companion object {
    const val COMMAND = "command"
    val ZT_EXEC_METHODS = setOf(COMMAND, "commandSplit")
    val RUNTIME_RECEIVERS = setOf("getruntime", "runtime", "rt")
    val LIST_FACTORIES = setOf("listOf", "arrayOf", "mutableListOf", "arrayListOf")
    val SHELL_TOKENS =
        setOf(
            "sh",
            "bash",
            "zsh",
            "cmd",
            "cmd.exe",
            "powershell",
            "/bin/sh",
            "/bin/bash",
            "-c",
            "/c",
        )
  }
}
