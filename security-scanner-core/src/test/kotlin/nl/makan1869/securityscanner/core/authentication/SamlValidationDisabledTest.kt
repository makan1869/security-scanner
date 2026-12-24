package nl.makan1869.securityscanner.core.authentication

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SamlValidationDisabledTest {

  private val rule = SamlValidationDisabled(Config.empty)

  @Test
  fun `reports disabled OneLogin validation`() {
    val code =
        """
        import com.onelogin.saml2.settings.SettingsBuilder
        fun a(settings: Saml2Settings) {
            settings.setStrict(false)
            settings.isStrict = false
            settings.setWantAssertionsSigned(false)
            settings.isWantAssertionsSigned = false
            settings.setWantMessagesSigned(false)
            settings.wantMessagesSigned = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(6)
  }

  @Test
  fun `reports disabled OpenSAML signature requirement`() {
    val code =
        """
        import org.opensaml.saml.saml2.core.Response
        fun a(x: Validator) {
            x.setSignatureRequired(false)
            x.isSignatureRequired = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report enabled settings or files without the SAML imports`() {
    val code =
        """
        import com.onelogin.saml2.settings.SettingsBuilder
        fun a(settings: Saml2Settings) {
            settings.setStrict(true)
            settings.isWantAssertionsSigned = true
            settings.setWantAssertionsEncrypted(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report look-alike APIs without a SAML import`() {
    val code =
        """
        fun a(x: Other) {
            x.setStrict(false)
            x.setSignatureRequired(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
