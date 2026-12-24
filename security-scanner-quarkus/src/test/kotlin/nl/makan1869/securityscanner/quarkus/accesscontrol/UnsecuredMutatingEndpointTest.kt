package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UnsecuredMutatingEndpointTest {

  private val rule = UnsecuredMutatingEndpoint(Config.empty)

  @Test
  fun `reports unannotated POST`() {
    val code =
        """
        @Path("/orders")
        class OrderResource {
            @POST
            fun create(order: Order) = orders.add(order)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports PUT PATCH and DELETE`() {
    val code =
        """
        @Path("/orders")
        class OrderResource {
            @PUT fun a() {}
            @PATCH fun b() {}
            @DELETE fun c() {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report GET`() {
    val code =
        """
        @Path("/orders")
        class OrderResource {
            @GET
            fun list() = orders
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report method with RolesAllowed`() {
    val code =
        """
        @Path("/orders")
        class OrderResource {
            @POST
            @RolesAllowed("admin")
            fun create(order: Order) = orders.add(order)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report class with Authenticated`() {
    val code =
        """
        @Authenticated
        @Path("/orders")
        class OrderResource {
            @POST fun create() {}
            @DELETE fun remove() {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report PermissionsAllowed DenyAll and PermitAll`() {
    val code =
        """
        @Path("/orders")
        class OrderResource {
            @POST @PermissionsAllowed("write") fun a() {}
            @POST @DenyAll fun b() {}
            @POST @PermitAll fun c() {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report rest client interface`() {
    val code =
        """
        @RegisterRestClient
        @Path("/orders")
        interface OrderClient {
            @POST
            fun create(order: Order): Order
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report abstract interface method`() {
    val code =
        """
        interface OrderApi {
            @POST
            fun create(order: Order): Order
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
