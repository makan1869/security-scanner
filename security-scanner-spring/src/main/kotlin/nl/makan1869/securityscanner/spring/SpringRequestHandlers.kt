package nl.makan1869.securityscanner.spring

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.annotationNames
import nl.makan1869.securityscanner.psi.hasAnnotation
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtUserType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

// Helpers for recognising Spring MVC / WebFlux request handlers and the parameters that carry
// user input.

/** Spring MVC / WebFlux request-handling annotations. */
internal val REQUEST_MAPPING_ANNOTATIONS: Set<String> =
    setOf(
        "RequestMapping",
        "GetMapping",
        "PostMapping",
        "PutMapping",
        "PatchMapping",
        "DeleteMapping",
    )

/** Annotations that bind request data to a handler parameter. */
internal val REQUEST_PARAMETER_ANNOTATIONS: Set<String> =
    setOf(
        "RequestParam",
        "PathVariable",
        "RequestHeader",
        "RequestBody",
        "CookieValue",
        "MatrixVariable",
        "RequestPart",
        "ModelAttribute",
    )

/**
 * Spring Shell command annotations: `@ShellMethod` (Spring Shell 2) and `@Command` (Spring Shell
 * 3). The parameters of such a command come from whoever can reach the shell.
 */
internal val SHELL_COMMAND_ANNOTATIONS: Set<String> = setOf("ShellMethod", "Command")

/** `true` if this function is a Spring Shell command. */
internal fun KtNamedFunction.isShellCommand(): Boolean =
    hasAnnotation(*SHELL_COMMAND_ANNOTATIONS.toTypedArray())

/** Spring for GraphQL handler annotations. */
internal val GRAPHQL_HANDLER_ANNOTATIONS: Set<String> =
    setOf("QueryMapping", "MutationMapping", "SubscriptionMapping", "SchemaMapping", "BatchMapping")

/** Spring messaging (STOMP / WebSocket) handler annotations. */
internal val MESSAGE_HANDLER_ANNOTATIONS: Set<String> = setOf("MessageMapping", "SubscribeMapping")

private val GRAPHQL_ARGUMENT_ANNOTATIONS = setOf("Argument", "Arguments")
private val MESSAGE_INPUT_ANNOTATIONS = setOf("Payload", "DestinationVariable", "Header", "Headers")

// Parameter types of messaging handlers that the framework injects. Clients do not send them.
private val MESSAGE_CONTEXT_TYPES =
    setOf(
        "Principal",
        "Authentication",
        "SimpMessageHeaderAccessor",
        "StompHeaderAccessor",
        "MessageHeaders",
        "MessageHeaderAccessor",
        "Message",
        "SimpMessagingTemplate",
        "MessageChannel",
        "WebSocketSession",
        "Locale",
        "Map",
        "Throwable",
        "Exception",
    )

/** `true` if this function is a Spring for GraphQL handler. */
internal fun KtNamedFunction.isGraphQlHandler(): Boolean =
    hasAnnotation(*GRAPHQL_HANDLER_ANNOTATIONS.toTypedArray())

/**
 * `true` if this function is a Spring for GraphQL handler or a Spring messaging (STOMP) handler.
 * Clients send their parameters, but the handler does not produce an HTTP response.
 */
internal fun KtNamedFunction.isMessagingHandler(): Boolean =
    isGraphQlHandler() || hasAnnotation(*MESSAGE_HANDLER_ANNOTATIONS.toTypedArray())

/**
 * `true` if this function is a request handler, Shell command, GraphQL handler or STOMP handler.
 */
internal fun KtNamedFunction.isUserInputHandler(): Boolean =
    hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) ||
        isShellCommand() ||
        isMessagingHandler()

private val KtParameter.simpleTypeName: String?
  get() {
    val element = typeReference?.typeElement
    val userType = element as? KtUserType ?: element?.firstChild as? KtUserType
    return userType?.referencedName
  }

/**
 * The parameters of this function that carry user input. These are:
 * - The request-bound parameters of a request handler.
 * - All parameters of a Spring Shell command.
 * - The `@Argument` parameters of a GraphQL handler.
 * - The payload, destination variables and headers of a messaging handler.
 */
internal fun KtNamedFunction.userInputParameters(): List<KtParameter> {
  val shell = isShellCommand()
  val graphQl = isGraphQlHandler()
  val messaging = hasAnnotation(*MESSAGE_HANDLER_ANNOTATIONS.toTypedArray())
  return valueParameters.filter { parameter ->
    val annotations = parameter.annotationNames
    shell ||
        annotations.any(REQUEST_PARAMETER_ANNOTATIONS::contains) ||
        graphQl && annotations.any(GRAPHQL_ARGUMENT_ANNOTATIONS::contains) ||
        messaging &&
            (annotations.any(MESSAGE_INPUT_ANNOTATIONS::contains) ||
                annotations.isEmpty() && parameter.simpleTypeName !in MESSAGE_CONTEXT_TYPES)
  }
}

/**
 * Names of the parameters of the enclosing function that carry user input, see
 * [userInputParameters].
 */
internal fun PsiElement.userInputParameterNames(): Set<String> {
  val function = getParentOfType<KtNamedFunction>(strict = false) ?: return emptySet()
  return function.userInputParameters().mapNotNullTo(mutableSetOf()) { it.name }
}
