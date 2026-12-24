package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.psiUtil.parents

private val FILE_CONSTRUCTORS =
    setOf(
        "File",
        "FileInputStream",
        "FileOutputStream",
        "FileReader",
        "FileWriter",
        "RandomAccessFile",
        "FileSystemResource",
        "UrlResource",
        "ClassPathResource",
    )
private val PATH_FACTORIES = setOf("get", "of")
private val PATH_FACTORY_RECEIVERS = setOf("Paths", "Path")
private val RESOLVE_METHODS = setOf("resolve", "resolveSibling")

/**
 * Reports file-system access inside a Spring request handler or Spring Shell command
 * (`@ShellMethod` or `@Command`, whose parameters are typed in by whoever can reach the shell)
 * where the path is built from user input (request parameters, path variables, or the original name
 * of an uploaded file). The rule also examines Spring for GraphQL handlers (`@QueryMapping`) and
 * STOMP message handlers (`@MessageMapping`). In these handlers, `@Argument` and payload parameters
 * are user input. Input such as `../../etc/passwd` escapes the intended directory. Reduce the input
 * to a plain file name (`FilenameUtils.getName(x)`, `Paths.get(x).fileName`) or normalize the
 * resolved path and verify it still starts with the base directory.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/download")
 * fun download(@RequestParam name: String) = FileSystemResource(File(baseDir, name))
 *
 * @PostMapping("/upload")
 * fun upload(@RequestPart file: MultipartFile) {
 *   file.transferTo(baseDir.resolve(file.originalFilename!!))
 * }
 *
 * @ShellMethod("Show a file")
 * fun show(@ShellOption file: String) = File(baseDir, file).readText()
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/download")
 * fun download(@RequestParam name: String) =
 *     FileSystemResource(File(baseDir, FilenameUtils.getName(name)))
 * ```
 */
class PathTraversal(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "File paths should not be built from user input.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val userInput =
        expression.handlerUserInput(includeShell = true, includeMessaging = true) ?: return
    val ancestors = expression.parents.toList()
    val coveredElsewhere =
        ancestors.any { it is KtExpression && it.isFileNameReduction() } ||
            ancestors.filterIsInstance<KtCallExpression>().any { it.isTaintedSink(userInput) }
    if (!coveredElsewhere && expression.isTaintedSink(userInput)) {
      report(
          expression,
          "File path is built from user input (path traversal); use only the file name " +
              "(FilenameUtils.getName) or normalize the path and check it stays inside the base " +
              "directory.",
      )
    }
  }

  private fun KtCallExpression.isTaintedSink(userInput: UserInput): Boolean =
      isFileSystemSink() && valueArguments.any { userInput.isTainted(it) }

  private fun KtCallExpression.isFileSystemSink(): Boolean =
      when {
        calleeName in FILE_CONSTRUCTORS -> receiverExpression == null
        calleeName in PATH_FACTORIES -> receiverName in PATH_FACTORY_RECEIVERS
        calleeName in RESOLVE_METHODS -> receiverExpression != null
        else -> false
      }
}
