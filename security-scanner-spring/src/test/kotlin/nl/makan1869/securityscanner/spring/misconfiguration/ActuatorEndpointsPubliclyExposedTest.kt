package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ActuatorEndpointsPubliclyExposedTest {

  private val rule = ActuatorEndpointsPubliclyExposed(Config.empty)

  @Test
  fun `reports toAnyEndpoint permitAll`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.authorizeHttpRequests { it.requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll() }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports toAnyEndpoint with excluding`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.authorizeHttpRequests {
                it.requestMatchers(EndpointRequest.toAnyEndpoint().excluding(HealthEndpoint::class.java)).permitAll()
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports actuator wildcard path permitAll`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.authorizeHttpRequests { it.requestMatchers("/actuator/**").permitAll() }
            http.authorizeRequests().antMatchers("/actuator/*").permitAll()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports Kotlin DSL authorize with permitAll`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http {
                authorizeHttpRequests {
                    authorize(EndpointRequest.toAnyEndpoint(), permitAll)
                    authorize("/actuator/**", permitAll)
                }
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report health only or secured actuator`() {
    val code =
        """
        fun a(http: HttpSecurity) {
            http.authorizeHttpRequests {
                it.requestMatchers(EndpointRequest.to(HealthEndpoint::class.java)).permitAll()
                it.requestMatchers("/actuator/health").permitAll()
                it.requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ADMIN")
                it.requestMatchers("/actuator/**").authenticated()
                it.requestMatchers("/actuator/**").hasRole("ADMIN").requestMatchers("/public/**").permitAll()
                it.anyRequest().permitAll()
            }
            http { authorizeHttpRequests { authorize("/actuator/health", permitAll)
                authorize(EndpointRequest.toAnyEndpoint(), hasRole("ADMIN")) } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
