package nl.makan1869.securityscanner.spring.integrity

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UnsafeDeserializationTest {

  private val rule = UnsafeDeserialization(Config.empty)

  @Test
  fun `reports Spring serializers`() {
    val code =
        """
        fun f() {
            JdkSerializationRedisSerializer()
            DefaultDeserializer()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports HTTP invoker exporters`() {
    val code =
        """
        fun f() = HttpInvokerServiceExporter()
        class E : RemoteInvocationSerializingExporter()
        class F : org.springframework.remoting.rmi.RemoteInvocationSerializingExporter()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report plain JVM sinks that the core rule covers`() {
    val code =
        """
        fun f(input: InputStream, bytes: ByteArray) {
            ObjectInputStream(input).readObject()
            XMLDecoder(input)
            SerializationUtils.deserialize<Any>(bytes)
            Yaml()
            XStream()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report safe Spring serializers`() {
    val code = "fun f() = GenericJackson2JsonRedisSerializer()"
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `message names the sink`() {
    val findings = rule.lint("val x = JdkSerializationRedisSerializer()", compile = false)
    assertThat(findings.single().message)
        .startsWith("[A08:2025]")
        .contains("JdkSerializationRedisSerializer")
  }
}
