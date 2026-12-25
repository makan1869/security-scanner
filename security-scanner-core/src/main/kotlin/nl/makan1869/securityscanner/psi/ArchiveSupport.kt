package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtPostfixExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

private const val FILE_CLASS = "File"
private const val GET_NAME = "getName"
private val NAME_SELECTORS = setOf("name", GET_NAME)
private val REDUCING_SELECTORS = setOf("name", GET_NAME, "fileName", "getFileName")
private val PATH_FACTORY_RECEIVERS = setOf("Paths", "Path")
private val PATH_FACTORIES = setOf("get", "of")
private val RESOLVERS = setOf("resolve", "resolveSibling")

/**
 * The calls in this function that build a file path from the name of an archive entry. The name
 * must come from a ZIP, JAR or TAR entry. The code must not reduce it to its last path segment. The
 * calls are `File(..)`, `resolve(..)`, `Paths.get(..)` and `Path.of(..)`. The name can be direct or
 * come through one local `val`.
 */
@InternalSecurityScannerApi
fun KtNamedFunction.archiveNameSinks(): Set<KtCallExpression> {
  val sinks = linkedSetOf<KtCallExpression>()
  val nameVariables = mutableSetOf<String>()
  for (node in entryNames(entryVariables())) {
    if (node.isReduced()) continue
    val sink = node.enclosingSink()
    val declaration = node.getParentOfType<KtProperty>(strict = true)
    if (sink != null) {
      sinks += sink
    } else if (declaration?.isLocal == true) {
      declaration.name?.let { nameVariables += it }
    }
  }
  collectDescendantsOfType<KtNameReferenceExpression> {
        it.getReferencedName() in nameVariables && !it.isReduced()
      }
      .mapNotNullTo(sinks) { it.enclosingSink() }
  return sinks
}

// Expressions such as `entry.name`, `entry.getName()` and `zip.nextEntry!!.name`.
private fun KtNamedFunction.entryNames(entries: Set<String>): List<KtExpression> =
    collectDescendantsOfType<KtQualifiedExpression> { qualified ->
      qualified.selectorName in NAME_SELECTORS && qualified.receiverExpression.isEntry(entries)
    }

private fun KtExpression.isEntry(entries: Set<String>): Boolean {
  val expression = if (this is KtPostfixExpression) baseExpression ?: this else this
  return expression is KtNameReferenceExpression && expression.getReferencedName() in entries ||
      expression.isEntrySource() ||
      expression is KtDotQualifiedExpression &&
          expression.selectorExpression?.isEntrySource() == true
}

// `true` if the code reduces the name to its last path segment.
private fun KtExpression.isReduced(): Boolean =
    parents
        .takeWhile { it !is KtNamedFunction }
        .any { ancestor ->
          when (ancestor) {
            is KtQualifiedExpression ->
                ancestor.selectorName in REDUCING_SELECTORS &&
                    ancestor.receiverExpression.isPathCall()
            is KtCallExpression ->
                ancestor.calleeName == GET_NAME && ancestor.receiverName == "FilenameUtils"
            else -> false
          }
        }

private fun KtExpression.isPathCall(): Boolean {
  val call =
      this as? KtCallExpression
          ?: (this as? KtQualifiedExpression)?.selectorExpression as? KtCallExpression
  return call != null && (call.calleeName == FILE_CLASS || call.isPathFactory())
}

private fun KtCallExpression.isPathFactory(): Boolean =
    calleeName in PATH_FACTORIES && receiverName in PATH_FACTORY_RECEIVERS

private fun PsiElement.enclosingSink(): KtCallExpression? =
    parents
        .takeWhile { it !is KtNamedFunction }
        .filterIsInstance<KtCallExpression>()
        .firstOrNull { call ->
          call.calleeName == FILE_CLASS && call.receiverName == null ||
              call.calleeName in RESOLVERS ||
              call.isPathFactory()
        }
