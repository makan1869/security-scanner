package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtNameReferenceExpression

/**
 * Reports Redis Lua scripts that the code builds from dynamic strings or request-handler input. The
 * rule examines `RedisScript.of(script)`, `DefaultRedisScript(script)`, `setScriptText(script)`,
 * `scriptText = script` and `eval(script, ..)` on a Redis connection or scripting commands. The
 * rule reports the creation of a script. It does not report the execution of a script
 * (`redisTemplate.execute(script, ..)`) again. Constant scripts and scripts that a
 * `ResourceScriptSource` loads are safe.
 *
 * Noncompliant:
 * ```kotlin
 * val script = RedisScript.of<Long>("return redis.call('get', '$key')", Long::class.java)
 * connection.scriptingCommands().eval("return redis.call('del', '$key')".toByteArray(), ReturnType.INTEGER, 0)
 * val s = DefaultRedisScript<Long>().apply { setScriptText("return $body") }
 * ```
 *
 * Compliant:
 * ```kotlin
 * val script = RedisScript.of<Long>("return redis.call('get', KEYS[1])", Long::class.java)
 * redisTemplate.execute(script, listOf(key))
 * val s = DefaultRedisScript<Long>().apply { setLocation(ClassPathResource("scripts/get.lua")) }
 * ```
 */
class RedisScriptInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not build Redis Lua scripts from dynamic strings.",
    ) {

  @Configuration("receivers of 'eval' that denote a Redis connection or scripting commands")
  private val evalReceiverPattern: Regex by
      config("(?i).*(connection|scripting|redis|jedis|commands).*") { it.toRegex() }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val name = expression.calleeName ?: return
    val isSink =
        when (name) {
          "of" -> expression.receiverName == "RedisScript"
          "DefaultRedisScript",
          "setScriptText" -> true
          "eval" -> expression.receiverName?.let(evalReceiverPattern::matches) == true
          else -> false
        }
    if (isSink && expression.argument(0)?.isDynamicOrUserInput() == true) {
      reportScript(expression, name)
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (expression.operationToken != KtTokens.EQ) return
    val target = expression.left
    val property =
        (target as? KtNameReferenceExpression)?.getReferencedName()
            ?: (target as? KtDotQualifiedExpression)?.selectorExpression?.text
    if (property == "scriptText" && expression.right?.isDynamicOrUserInput() == true) {
      reportScript(expression, "scriptText")
    }
  }

  private fun reportScript(
      element: KtElement,
      name: String,
  ) {
    report(
        element,
        "'$name' receives a Redis Lua script built from dynamic values. This allows script " +
            "injection. Use a constant script. Pass values as KEYS / ARGV.",
    )
  }
}
