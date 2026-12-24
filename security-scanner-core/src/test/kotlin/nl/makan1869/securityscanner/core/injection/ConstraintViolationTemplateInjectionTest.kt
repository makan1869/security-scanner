package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ConstraintViolationTemplateInjectionTest {

  private val rule = ConstraintViolationTemplateInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic templates`() {
    val code =
        """
        fun f(context: ConstraintValidatorContext, v: String) {
            context.buildConstraintViolationWithTemplate("Bad: ${'$'}v").addConstraintViolation()
            context.buildConstraintViolationWithTemplate("Bad: " + v).addConstraintViolation()
            val message = String.format("Bad: %s", v)
            context.buildConstraintViolationWithTemplate(message).addConstraintViolation()
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `does not report constants or escaped values`() {
    val code =
        """
        const val TEMPLATE = "Bad"
        fun f(context: ConstraintValidatorContext, v: String) {
            context.buildConstraintViolationWithTemplate("Bad").addConstraintViolation()
            context.buildConstraintViolationWithTemplate(TEMPLATE).addConstraintViolation()
            context.buildConstraintViolationWithTemplate("Bad: " + escapeEL(v)).addConstraintViolation()
            context.buildConstraintViolationWithTemplate("Bad: ${'$'}{HibernateValidator.escapeMessageParameter(v)}").addConstraintViolation()
            context.buildConstraintViolationWithTemplate(message).addConstraintViolation()
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }
}
