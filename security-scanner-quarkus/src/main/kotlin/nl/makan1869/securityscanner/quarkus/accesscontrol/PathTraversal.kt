package nl.makan1869.securityscanner.quarkus.accesscontrol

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
    )
private val PATH_FACTORIES = setOf("get", "of")
private val PATH_FACTORY_RECEIVERS = setOf("Paths", "Path")
private val RESOLVE_METHODS = setOf("resolve", "resolveSibling")
private val FILES_METHODS =
    setOf(
        "readAllBytes",
        "readString",
        "readAllLines",
        "lines",
        "newInputStream",
        "newOutputStream",
        "newBufferedReader",
        "newBufferedWriter",
        "write",
        "writeString",
        "copy",
        "move",
        "delete",
        "deleteIfExists",
        "createFile",
        "createDirectory",
        "createDirectories",
        "list",
        "walk",
        "exists",
    )

/**
 * Reports file-system access inside a Quarkus request handler where the code builds the path from
 * user input. User input is path, query, form or header parameters, the request body, or the file
 * name of an uploaded `FileUpload`. The rule also examines GraphQL operations and WebSocket message
 * handlers. Input such as `../../etc/passwd` escapes the intended directory. Reduce the input to a
 * plain file name (`FilenameUtils.getName(x)`, `Paths.get(x).fileName`). Alternatively, normalize
 * the resolved path and verify that it still starts with the base directory.
 *
 * Noncompliant:
 * ```kotlin
 * @GET
 * @Path("{name}")
 * fun download(@PathParam("name") name: String) = File(baseDir, name)
 *
 * @POST
 * fun upload(@RestForm file: FileUpload) {
 *   Files.copy(file.uploadedFile(), baseDir.resolve(file.fileName()))
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GET
 * @Path("{name}")
 * fun download(@PathParam("name") name: String) = File(baseDir, FilenameUtils.getName(name))
 * ```
 */
class PathTraversal(config: Config) :
    SecurityRule(config, OwaspCategory.A01, "Do not build file paths from user input.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (!expression.isFileSystemSink()) return
    val userInput =
        expression.handlerUserInput(includeMessaging = true) { it.containsSink() } ?: return
    val ancestors = expression.parents.toList()
    val coveredElsewhere =
        ancestors.any { it is KtExpression && it.isFileNameReduction() } ||
            ancestors.filterIsInstance<KtCallExpression>().any { it.isTaintedSink(userInput) }
    if (!coveredElsewhere && expression.isTaintedSink(userInput)) {
      report(
          expression,
          "The code builds a file path from user input (path traversal). Use only the file name " +
              "(FilenameUtils.getName). Alternatively, normalize the path and check that it stays " +
              "inside the base " +
              "directory.",
      )
    }
  }

  private fun KtExpression.containsSink(): Boolean =
      (this as? KtCallExpression)?.isFileSystemSink() == true ||
          children.any { (it as? KtExpression)?.containsSink() == true }

  private fun KtCallExpression.isTaintedSink(userInput: UserInput): Boolean =
      isFileSystemSink() && valueArguments.any { userInput.isTainted(it) }

  private fun KtCallExpression.isFileSystemSink(): Boolean =
      when {
        calleeName in FILE_CONSTRUCTORS -> receiverExpression == null
        calleeName in PATH_FACTORIES -> receiverName in PATH_FACTORY_RECEIVERS
        calleeName in RESOLVE_METHODS -> receiverExpression != null
        calleeName in FILES_METHODS -> receiverName == "Files"
        else -> false
      }
}
