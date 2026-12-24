package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class DynamicCodeEvaluationTest {

  private val rule = DynamicCodeEvaluation(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports jsr223 engines`() {
    val code =
        """
        import javax.script.ScriptEngineManager
        fun f(s: String) {
            val engine = ScriptEngineManager().getEngineByName("js")
            engine.eval("run(${'$'}s)")
            ScriptEngineManager().getEngineByName("js").eval("run(" + s + ")")
            scriptEngine.eval("run(${'$'}s)")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports graalvm`() {
    val code =
        """
        import org.graalvm.polyglot.Context
        fun f(ctx: Context, s: String) {
            ctx.eval("js", "run(${'$'}s)")
            ctx.eval(Source.create("js", "run(${'$'}s)"))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `reports groovy`() {
    val code =
        """
        import groovy.lang.GroovyShell
        fun f(s: String) {
            GroovyShell().evaluate("run(${'$'}s)")
            val shell = GroovyShell()
            shell.parse("run(${'$'}s)")
            Eval.me("run(${'$'}s)")
            GroovyClassLoader().parseClass("class A { ${'$'}s }")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(4)
  }

  @Test
  fun `reports rhino el mvel and ognl`() {
    val code =
        """
        import org.mozilla.javascript.Context
        import jakarta.el.ExpressionFactory
        fun f(cx: Context, scope: Scriptable, factory: ExpressionFactory, ec: ELContext, s: String) {
            cx.evaluateString(scope, "run(${'$'}s)", "src", 1, null)
            factory.createValueExpression(ec, "#{${'$'}s}", Any::class.java)
            ELProcessor().eval("run(${'$'}s)")
            MVEL.eval("run(${'$'}s)", vars)
            Ognl.getValue("run(${'$'}s)", ctx, root)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `does not report constant scripts`() {
    val code =
        """
        import javax.script.ScriptEngineManager
        import org.graalvm.polyglot.Context
        import groovy.lang.GroovyShell
        fun f(engine: ScriptEngine, ctx: Context, s: String) {
            engine.eval("run()")
            engine.eval(script)
            ctx.eval("js", "run()")
            GroovyShell().evaluate("1 + 1")
            MVEL.eval("1 + 1", mapOf("s" to s))
            Ognl.getValue("name", ctx, root)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report look-alike apis or missing imports`() {
    val code =
        """
        fun f(engine: ScriptEngine, ctx: Context, s: String) {
            engine.eval("run(${'$'}s)")
            ctx.eval("js", "run(${'$'}s)")
            GroovyShell().evaluate("run(${'$'}s)")
            other.eval("run(${'$'}s)")
            parser.parse("run(${'$'}s)")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }
}
