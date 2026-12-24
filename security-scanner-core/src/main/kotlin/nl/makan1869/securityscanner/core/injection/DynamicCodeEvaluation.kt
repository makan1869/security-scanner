package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.dynamicSourceParts
import nl.makan1869.securityscanner.psi.importsAnyOf
import nl.makan1869.securityscanner.psi.receiverCreatedBy
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports code that a script engine evaluates from a dynamic string. The rule knows JSR-223 script
 * engines, GraalVM, Groovy, Rhino, Jakarta and Java EL, MVEL and OGNL. Input in an evaluated string
 * can run any code in the application. Do not build code from input. Use a constant script, and
 * pass the values as bindings or variables. See the OWASP Injection Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * engine.eval("compute($input)")
 * ```
 *
 * Compliant:
 * ```kotlin
 * engine.put("input", input)
 * engine.eval("compute(input)")
 * ```
 */
class DynamicCodeEvaluation(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Code that an engine evaluates should not be built from input.",
    ) {

  private val engines =
      listOf(
          Engine("GraalVM", arrayOf("org.graalvm.polyglot")) { c, n, _ -> isGraalEval(c, n) },
          Engine("The JSR-223 script engine", arrayOf("javax.script"), ::isScriptEngineEval),
          Engine("Groovy", arrayOf("groovy"), ::isGroovy),
          Engine("Rhino", arrayOf("org.mozilla.javascript")) { c, n, _ ->
            n == "evaluateString" && c.argument(1).isDynamic()
          },
          Engine("The Expression Language", arrayOf("jakarta.el", "javax.el")) { c, n, _ ->
            isExpressionLanguage(c, n)
          },
          Engine("MVEL", emptyArray()) { c, n, r ->
            r == "MVEL" && n in MVEL_SINKS && c.argument(0).isDynamic()
          },
          Engine("OGNL", emptyArray()) { c, n, r ->
            r == "Ognl" && n in OGNL_SINKS && c.argument(0).isDynamic()
          },
      )

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val engine = dynamicEngine(expression) ?: return
    report(
        expression,
        "$engine evaluates a string built from dynamic values. This allows code injection. " +
            "Use a constant script and pass the values as variables.",
    )
  }

  private fun dynamicEngine(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    val receiver = call.receiverName
    return engines
        .firstOrNull { engine ->
          (engine.imports.isEmpty() || call.importsAnyOf(*engine.imports)) &&
              engine.matches(call, name, receiver)
        }
        ?.label
  }

  private class Engine(
      val label: String,
      val imports: Array<String>,
      val matches: (KtCallExpression, String, String?) -> Boolean,
  )

  private fun isScriptEngineEval(call: KtCallExpression, name: String, receiver: String?): Boolean =
      name == "eval" &&
          receiver != null &&
          (ENGINE_NAME.matches(receiver) || call.receiverCreatedBy(ENGINE_FACTORIES)) &&
          call.argument(0).isDynamic()

  private fun isGraalEval(call: KtCallExpression, name: String): Boolean {
    if (name != "eval") return false
    val arguments = call.argumentExpressions
    val source =
        arguments.singleOrNull()?.let {
          (it as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression
        }
    return when {
      source != null -> source.calleeName == "create" && source.argument(1).isDynamic()
      arguments.size == 2 -> arguments[1].isDynamic()
      else -> false
    }
  }

  private fun isGroovy(call: KtCallExpression, name: String, receiver: String?): Boolean =
      when {
        receiver == "Eval" && name in EVAL_METHODS -> call.argumentExpressions.last().isDynamic()
        name in SHELL_METHODS && call.receiverCreatedBy(setOf("GroovyShell")) ->
            call.argument(0).isDynamic()
        name == "parseClass" && call.receiverCreatedBy(setOf("GroovyClassLoader")) ->
            call.argument(0).isDynamic()
        else -> false
      }

  private fun isExpressionLanguage(call: KtCallExpression, name: String): Boolean =
      when (name) {
        "createValueExpression",
        "createMethodExpression" -> call.argument(1).isDynamic()
        "eval" -> call.receiverCreatedBy(setOf("ELProcessor")) && call.argument(0).isDynamic()
        else -> false
      }

  private fun KtExpression?.isDynamic(): Boolean = this?.dynamicSourceParts() != null

  private companion object {
    val ENGINE_NAME = Regex("(?i).*engine.*")
    val ENGINE_FACTORIES = setOf("getEngineByName", "getEngineByExtension", "getEngineByMimeType")
    val EVAL_METHODS = setOf("me", "x", "xy", "xyz")
    val SHELL_METHODS = setOf("evaluate", "parse")
    val MVEL_SINKS = setOf("eval", "compileExpression")
    val OGNL_SINKS = setOf("getValue", "parseExpression")
  }
}
