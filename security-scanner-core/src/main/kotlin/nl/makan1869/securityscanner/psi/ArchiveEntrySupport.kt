package nl.makan1869.securityscanner.psi

import com.intellij.psi.PsiElement
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtForExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val ENTRY_GETTERS =
    setOf("getNextEntry", "getNextZipEntry", "getNextTarEntry", "getNextJarEntry")
private val ENTRY_PROPERTIES = setOf("nextEntry", "nextZipEntry", "nextTarEntry", "nextJarEntry")
private val ENTRY_TYPES =
    setOf("ZipEntry", "JarEntry", "ZipArchiveEntry", "TarArchiveEntry", "ArchiveEntry")
private val ZIP_RECEIVER = Regex("(?i).*(zip|jar).*")

// Names of variables that hold archive entries.
internal fun KtNamedFunction.entryVariables(): Set<String> {
  val names = mutableSetOf<String>()
  collectDescendantsOfType<KtParameter>().forEach { parameter ->
    val loopSource = (parameter.parent as? KtForExpression)?.loopRange
    if (parameter.hasEntryType() || loopSource?.containsEntrySource() == true) {
      parameter.name?.let { names += it }
    }
  }
  collectDescendantsOfType<KtProperty> { it.isLocal }
      .filter { it.hasEntryType() || it.initializer?.containsEntrySource() == true }
      .mapNotNullTo(names) { it.name }
  collectDescendantsOfType<KtBinaryExpression> { it.operationToken == KtTokens.EQ }
      .forEach { assignment ->
        val target = (assignment.left as? KtNameReferenceExpression)?.getReferencedName()
        val right = assignment.right
        if (target != null && right != null && assignment.assignsEntry(right)) names += target
      }
  collectDescendantsOfType<KtLambdaExpression>()
      .filter { it.receiverChain()?.containsEntrySource() == true }
      .forEach { lambda ->
        if (lambda.valueParameters.isEmpty()) {
          names += "it"
        } else {
          lambda.valueParameters.mapNotNullTo(names) { it.name }
        }
      }
  return names
}

private fun KtParameter.hasEntryType(): Boolean = typeReference.simpleTypeName() in ENTRY_TYPES

private fun KtProperty.hasEntryType(): Boolean = typeReference.simpleTypeName() in ENTRY_TYPES

private fun PsiElement?.simpleTypeName(): String? =
    this?.text?.trimEnd('?')?.substringAfterLast('.')

// `entry = zip.nextEntry` and `zip.nextEntry.also { entry = it }`.
private fun KtBinaryExpression.assignsEntry(right: KtExpression): Boolean {
  if (right.containsEntrySource()) return true
  val lambda = getParentOfType<KtLambdaExpression>(strict = true)
  return right.text == "it" && lambda?.receiverChain()?.containsEntrySource() == true
}

// The receiver of the call that takes this lambda as an argument.
private fun KtLambdaExpression.receiverChain(): KtExpression? =
    (getParentOfType<KtCallExpression>(strict = true)?.parent as? KtQualifiedExpression)
        ?.receiverExpression

private fun KtExpression.containsEntrySource(): Boolean =
    (listOf(this) + collectDescendantsOfType<KtExpression>()).any { it.isEntrySource() }

internal fun KtExpression.isEntrySource(): Boolean =
    when (this) {
      is KtNameReferenceExpression -> getReferencedName() in ENTRY_PROPERTIES
      is KtCallExpression ->
          when (calleeName) {
            in ENTRY_GETTERS -> true
            "entries",
            "getEntries" -> valueArguments.isEmpty()
            "stream" -> isArchiveStream()
            else -> false
          }
      else -> false
    }

private fun KtCallExpression.isArchiveStream(): Boolean {
  val receiver = receiverName.orEmpty()
  return ZIP_RECEIVER.matches(receiver) || receiver == "ZipFile" || receiver == "JarFile"
}
