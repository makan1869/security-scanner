package nl.makan1869.securityscanner.rules.integrity

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UnsafeDeserializationTest {

  private val rule = UnsafeDeserialization(Config.empty)

  @Test
  fun `reports ObjectInputStream without a filter`() {
    val code =
        """
        fun read(input: InputStream) = ObjectInputStream(input).readObject()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports a subclass of ObjectInputStream without resolveClass`() {
    val code =
        """
        val s = object : ObjectInputStream(input) {}
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report a filtered or restricted ObjectInputStream`() {
    val code =
        """
        fun read(input: InputStream) {
            val stream = ObjectInputStream(input)
            stream.objectInputFilter = ObjectInputFilter.Config.createFilter("com.acme.*;!*")
        }
        val s = object : ObjectInputStream(input) {
            override fun resolveClass(desc: ObjectStreamClass): Class<*> = TODO()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports XMLDecoder`() {
    val code =
        """
        fun f(input: InputStream) = XMLDecoder(input).readObject()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports XStream without an allow-list and accepts one with`() {
    val code =
        """
        fun bad() = XStream()
        fun good() = XStream().also { it.allowTypes(arrayOf(Dto::class.java)) }
        fun secure(): XStream { val x = XStream(); XStream.setupDefaultSecurity(x); return x }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Jackson default typing`() {
    val code =
        """
        fun f(mapper: ObjectMapper) {
            mapper.enableDefaultTyping()
            mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL)
            mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report Jackson default typing with a restrictive validator`() {
    val code =
        """
        fun f(mapper: ObjectMapper) {
            mapper.activateDefaultTyping(BasicPolymorphicTypeValidator.builder().allowIfSubType(Dto::class.java).build())
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports JsonTypeInfo class ids`() {
    val code =
        """
        @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
        interface A
        @JsonTypeInfo(use = JsonTypeInfo.Id.MINIMAL_CLASS, property = "@c")
        interface B
        @JsonTypeInfo(JsonTypeInfo.Id.CLASS)
        interface C
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report JsonTypeInfo with names`() {
    val code =
        """
        @JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
        interface A
        @JsonTypeInfo(use = JsonTypeInfo.Id.DEDUCTION)
        interface B
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports SerializationUtils deserialize`() {
    val code =
        """
        fun f(bytes: ByteArray) = SerializationUtils.deserialize<Any>(bytes)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report SerializationUtils serialize`() {
    val code =
        """
        fun f(o: Serializable) = SerializationUtils.serialize(o)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports snakeyaml Yaml with defaults or Constructor`() {
    val code =
        """
        fun f() {
            Yaml()
            Yaml(Constructor(Dto::class.java))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report snakeyaml with SafeConstructor`() {
    val code =
        """
        fun f() {
            Yaml(SafeConstructor(LoaderOptions()))
            Yaml(Representer(DumperOptions()))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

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
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports Kryo registration not required`() {
    val code =
        """
        fun f(kryo: Kryo) {
            kryo.isRegistrationRequired = false
            kryo.setRegistrationRequired(false)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report Kryo registration required`() {
    val code =
        """
        fun f(kryo: Kryo) {
            kryo.isRegistrationRequired = true
            kryo.setRegistrationRequired(true)
            registrationRequired = false
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `message names the sink`() {
    val findings = rule.lint("val x = XMLDecoder(input)", compile = false)
    assertThat(findings.single().message).startsWith("[A08:2025]").contains("XMLDecoder")
  }
}
