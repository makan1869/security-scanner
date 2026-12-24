package nl.makan1869.securityscanner.spring

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.hasAnnotation
import org.jetbrains.kotlin.psi.KtNamedFunction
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
 * 3). The parameters of such a command are typed in by whoever can reach the shell.
 */
internal val SHELL_COMMAND_ANNOTATIONS: Set<String> = setOf("ShellMethod", "Command")

/** `true` if this function is a Spring Shell command. */
internal fun KtNamedFunction.isShellCommand(): Boolean =
    hasAnnotation(*SHELL_COMMAND_ANNOTATIONS.toTypedArray())

/**
 * Names of the parameters of the enclosing function that carry user input: parameters of a Spring
 * request handler annotated with a request-binding annotation, and all parameters of a Spring Shell
 * command (whether or not they carry `@ShellOption`, `@Option` or `@Argument`).
 */
internal fun PsiElement.userInputParameterNames(): Set<String> {
  val function = getParentOfType<KtNamedFunction>(strict = false) ?: return emptySet()
  val shell = function.isShellCommand()
  return function.valueParameters
      .filter { shell || it.hasAnnotation(*REQUEST_PARAMETER_ANNOTATIONS.toTypedArray()) }
      .mapNotNullTo(mutableSetOf()) { it.name }
}
