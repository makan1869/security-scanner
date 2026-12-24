package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class TemplateInjectionTest {

  private val rule = TemplateInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports freemarker template sources`() {
    val code =
        """
        import freemarker.template.Template
        fun f(cfg: Configuration, name: String, loader: StringTemplateLoader) {
            Template("t", StringReader("Hello ${'$'}name"), cfg)
            Template("t", "Hello " + name, cfg)
            loader.putTemplate("t", "Hello ${'$'}name")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports velocity handlebars pebble and jinjava`() {
    val code =
        """
        import org.apache.velocity.app.Velocity
        import com.github.jknack.handlebars.Handlebars
        import io.pebbletemplates.pebble.PebbleEngine
        import com.hubspot.jinjava.Jinjava
        fun f(ctx: VelocityContext, w: Writer, velocityEngine: VelocityEngine, hb: Handlebars, pebble: PebbleEngine, j: Jinjava, s: String) {
            Velocity.evaluate(ctx, w, "t", "Hi ${'$'}s")
            velocityEngine.evaluate(ctx, w, "t", "Hi " + s)
            hb.compileInline("Hi ${'$'}s")
            pebble.getLiteralTemplate("Hi ${'$'}s")
            j.render("Hi ${'$'}s", mapOf<String, Any>())
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `reports a source held in a local val`() {
    val code =
        """
        import com.hubspot.jinjava.Jinjava
        fun f(j: Jinjava, s: String) {
            val src = "Hi ${'$'}s"
            j.renderForResult(src, mapOf<String, Any>())
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report constants or templates loaded by name`() {
    val code =
        """
        import freemarker.template.Template
        import com.hubspot.jinjava.Jinjava
        fun f(cfg: Configuration, loader: StringTemplateLoader, j: Jinjava, s: String) {
            cfg.getTemplate("hello.ftl")
            Template("t", StringReader("Hello"), cfg)
            loader.putTemplate("t", "Hello")
            j.render("Hi", mapOf("s" to s))
            j.render(template, mapOf("s" to s))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report without the library import`() {
    val code =
        """
        fun f(hb: Handlebars, j: Jinjava, s: String) {
            hb.compileInline("Hi ${'$'}s")
            j.render("Hi ${'$'}s", mapOf<String, Any>())
            Template("t", StringReader("Hi ${'$'}s"), cfg)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }
}
