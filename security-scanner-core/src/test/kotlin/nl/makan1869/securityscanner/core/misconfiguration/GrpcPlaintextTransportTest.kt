package nl.makan1869.securityscanner.core.misconfiguration

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class GrpcPlaintextTransportTest {

  private val rule = GrpcPlaintextTransport(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports plaintext on remote targets`() {
    val code =
        """
        val a = ManagedChannelBuilder.forAddress("api.example.com", 443).usePlaintext().build()
        val b = NettyChannelBuilder.forTarget("dns:///api.example.com:443").usePlaintext().build()
        val c = OkHttpChannelBuilder.forAddress(host, port).usePlaintext().build()
        fun f() {
            val builder = ManagedChannelBuilder.forAddress("10.0.0.5", 80)
            builder.usePlaintext()
            ManagedChannelBuilder.forTarget("x:1").apply { usePlaintext() }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `does not report local targets or other builders`() {
    val code =
        """
        val a = ManagedChannelBuilder.forAddress("localhost", 8080).usePlaintext().build()
        val b = ManagedChannelBuilder.forAddress("127.0.0.1", 8080).usePlaintext().build()
        val c = ManagedChannelBuilder.forTarget("localhost:8080").usePlaintext().build()
        val d = ManagedChannelBuilder.forTarget("[::1]:8080").usePlaintext().build()
        val e = NettyChannelBuilder.forAddress(InetSocketAddress("localhost", 80)).usePlaintext().build()
        val f = InProcessChannelBuilder.forName("x").usePlaintext().build()
        val g = ManagedChannelBuilder.forAddress("api.example.com", 443).useTransportSecurity().build()
        val h = other.usePlaintext()
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
