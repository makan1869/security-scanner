package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SpelInjectionTest {

  private val rule = SpelInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports parseExpression with non constant`() {
    val code =
        """
        fun f(input: String, parser: ExpressionParser) {
            SpelExpressionParser().parseExpression(input)
            parser.parseExpression("#{" + input + "}")
            parser.parseRaw(input)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports StandardEvaluationContext construction`() {
    val findings = lint("fun f(root: Any) = StandardEvaluationContext(root)")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).contains("SimpleEvaluationContext")
  }

  @Test
  fun `reports parse and context separately`() {
    val code =
        """
        fun f(input: String) {
            val ctx = StandardEvaluationContext()
            SpelExpressionParser().parseExpression(input).getValue(ctx)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `does not report constant expressions and simple context`() {
    val code =
        """
        const val EXPR = "name"
        fun f(parser: ExpressionParser) {
            parser.parseExpression("name")
            parser.parseExpression(EXPR)
            SimpleEvaluationContext.forReadOnlyDataBinding().build()
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
