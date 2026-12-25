package nl.makan1869.securityscanner.quarkus

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.annotationNames
import nl.makan1869.securityscanner.psi.hasAnnotation
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtUserType
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers for recognising Quarkus REST (JAX-RS) resource methods, Reactive Routes and the
// parameters that carry user input.

/** JAX-RS HTTP method annotations. */
internal val HTTP_METHOD_ANNOTATIONS: Set<String> =
    setOf("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

/** JAX-RS HTTP method annotations of state-changing requests. */
internal val MUTATING_HTTP_METHOD_ANNOTATIONS: Set<String> = setOf("POST", "PUT", "PATCH", "DELETE")

/** Quarkus Reactive Routes handler annotations. */
internal val ROUTE_ANNOTATIONS: Set<String> = setOf("Route")

/**
 * Annotations that bind request data to a parameter: JAX-RS, Quarkus REST (`@RestQuery`, ...) and
 * Reactive Routes (`@Param`, `@Body`).
 */
internal val REQUEST_PARAMETER_ANNOTATIONS: Set<String> =
    setOf(
        "PathParam",
        "QueryParam",
        "FormParam",
        "HeaderParam",
        "CookieParam",
        "MatrixParam",
        "BeanParam",
        "RestPath",
        "RestQuery",
        "RestForm",
        "RestHeader",
        "RestCookie",
        "RestMatrix",
        "Param",
        "Body",
    )

/** Parameter types that the framework injects. They never carry the request body. */
internal val CONTEXT_PARAMETER_TYPES: Set<String> =
    setOf(
        "SecurityContext",
        "UriInfo",
        "HttpHeaders",
        "Request",
        "ResourceInfo",
        "SimpleResourceInfo",
        "ContainerRequestContext",
        "Providers",
        "Application",
        "Sse",
        "SseEventSink",
        "HttpServerRequest",
        "HttpServerResponse",
        "RoutingContext",
        "RoutingExchange",
        "ServerRequestContext",
        "AsyncResponse",
    )

/** `true` for a JAX-RS resource method or a Reactive Routes handler. */
internal fun KtNamedFunction.isRequestHandler(): Boolean =
    hasAnnotation(*HTTP_METHOD_ANNOTATIONS.toTypedArray()) ||
        hasAnnotation(*ROUTE_ANNOTATIONS.toTypedArray())

/** `true` for a JAX-RS resource method that handles a state-changing request. */
internal fun KtNamedFunction.isMutatingResourceMethod(): Boolean =
    hasAnnotation(*MUTATING_HTTP_METHOD_ANNOTATIONS.toTypedArray())

/** The resource class (annotated `@Path`) that declares this function, if any. */
internal val KtNamedFunction.resourceClass: KtClassOrObject?
  get() = containingClassOrObject?.takeIf { it.hasAnnotation("Path") }

/**
 * The request body parameter of a JAX-RS resource method: the parameter without a binding
 * annotation or `@Context` whose type the framework does not inject.
 */
internal val KtNamedFunction.bodyParameter: KtParameter?
  get() = valueParameters.firstOrNull { parameter ->
    isRequestHandler() &&
        parameter.annotationNames.none { it in REQUEST_PARAMETER_ANNOTATIONS || it == "Context" } &&
        parameter.typeName !in CONTEXT_PARAMETER_TYPES
  }

/** The simple name of the parameter's declared type, without type arguments or nullability. */
internal val KtParameter.typeName: String?
  get() {
    val element = typeReference?.typeElement
    val userType = element as? KtUserType ?: element?.firstChild as? KtUserType
    return userType?.referencedName
  }

/** WebSocket message handler annotations (Quarkus WebSockets Next and Jakarta WebSocket). */
internal val WEBSOCKET_MESSAGE_ANNOTATIONS: Set<String> =
    setOf("OnTextMessage", "OnBinaryMessage", "OnMessage")

/**
 * SmallRye GraphQL handler annotations. They need a GraphQL import, because the names are common.
 */
internal val GRAPHQL_ANNOTATIONS: Set<String> = setOf("Query", "Mutation")

private val GRAPHQL_PACKAGES = listOf("org.eclipse.microprofile.graphql", "io.smallrye.graphql")

// Parameter types of messaging handlers that the framework injects. They carry no client data.
private val MESSAGING_CONTEXT_TYPES: Set<String> =
    setOf(
        "WebSocketConnection",
        "WebSocketClientConnection",
        "HandshakeRequest",
        "Session",
        "CloseReason",
        "EndpointConfig",
        "Throwable",
        "Exception",
        "DataFetchingEnvironment",
        "Context",
    )

/**
 * `true` for a SmallRye GraphQL operation: `@Query` or `@Mutation` in a file with a GraphQL import.
 */
internal fun KtNamedFunction.isGraphQlOperation(): Boolean =
    hasAnnotation(*GRAPHQL_ANNOTATIONS.toTypedArray()) &&
        containingKtFile.importDirectives.any { directive ->
          GRAPHQL_PACKAGES.any { directive.importPath?.pathStr?.startsWith(it) == true }
        }

/**
 * `true` for a GraphQL operation or a WebSocket message handler. The client sends their parameters,
 * but the handler does not produce an HTTP response.
 */
internal fun KtNamedFunction.isMessagingHandler(): Boolean =
    isGraphQlOperation() || hasAnnotation(*WEBSOCKET_MESSAGE_ANNOTATIONS.toTypedArray())

/**
 * Names of the parameters of the enclosing function that carry user input. For a request handler,
 * these are the parameters with a request-binding annotation and the request body parameter. For a
 * GraphQL operation or WebSocket message handler, these are all parameters. The exceptions are the
 * parameters that the framework injects and the `@Source` parameter of a GraphQL field resolver.
 */
internal fun PsiElement.userInputParameterNames(): Set<String> {
  val function = getParentOfType<KtNamedFunction>(strict = false) ?: return emptySet()
  val parameters =
      when {
        function.isRequestHandler() ->
            function.valueParameters.filter {
              it.annotationNames.any(REQUEST_PARAMETER_ANNOTATIONS::contains) ||
                  it == function.bodyParameter
            }
        function.isMessagingHandler() ->
            function.valueParameters.filter {
              "Source" !in it.annotationNames && it.typeName !in MESSAGING_CONTEXT_TYPES
            }
        else -> emptyList()
      }
  return parameters.mapNotNullTo(mutableSetOf()) { it.name }
}
