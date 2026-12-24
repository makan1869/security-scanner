package nl.makan1869.securityscanner.spring.accesscontrol

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import nl.makan1869.securityscanner.spring.isMessagingHandler
import nl.makan1869.securityscanner.spring.isShellCommand
import nl.makan1869.securityscanner.spring.userInputParameters
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val MULTIPART_TYPES = setOf("MultipartFile", "FilePart")
private val UPLOAD_FILENAME_PROPERTIES = setOf("originalFilename", "filename")
private val FILENAME_ONLY_PROPERTIES = setOf("fileName")

/**
 * User-controlled values inside a Spring request handler: the handler's request-bound parameters,
 * the file names of uploaded files, and local values derived from them.
 */
internal class UserInput(parameters: Set<String>, private val uploads: Set<String>) {
  private val names = parameters.toMutableSet()

  /** Registers local `val`s whose initializer is user input, in source order. */
  fun propagateThrough(function: KtNamedFunction) {
    function.collectDescendantsOfType<KtProperty>().forEach { property ->
      val name = property.name
      val initializer = property.initializer
      if (name != null && initializer != null && isTainted(initializer)) names += name
    }
  }

  /**
   * `true` if [element] references user input, ignoring parts that are reduced to a plain file name
   * (`FilenameUtils.getName(x)`, `Paths.get(x).fileName`, `File(x).name`).
   */
  fun isTainted(element: PsiElement): Boolean =
      when {
        element is KtExpression && element.isFileNameReduction() -> false
        element is KtNameReferenceExpression ->
            element.isVariableReference() && element.text in names
        element is KtExpression && element.isUploadFileName() -> true
        else -> element.children.any { isTainted(it) }
      }

  private fun KtExpression.isUploadFileName(): Boolean {
    val receiver =
        (this as? KtDotQualifiedExpression)?.receiverExpression
            ?: (this as? KtSafeQualifiedExpression)?.receiverExpression
            ?: return false
    return selectorName in UPLOAD_FILENAME_PROPERTIES &&
        (receiver.unwrapParentheses() as? KtNameReferenceExpression)?.text in uploads
  }

  private fun KtNameReferenceExpression.isVariableReference(): Boolean {
    val parent = parent
    val selector =
        (parent as? KtDotQualifiedExpression)?.selectorExpression
            ?: (parent as? KtSafeQualifiedExpression)?.selectorExpression
    return selector !== this
  }
}

/**
 * The user input available at this element, or `null` when the element is not inside a Spring
 * request handler (a function annotated with a request mapping annotation). With [includeShell],
 * Spring Shell commands count as handlers too, and all their parameters are user input. With
 * [includeMessaging], Spring for GraphQL and STOMP message handlers count as well. Rules about the
 * HTTP response keep both flags off.
 */
internal fun PsiElement.handlerUserInput(
    includeShell: Boolean = false,
    includeMessaging: Boolean = false,
): UserInput? {
  var function = getParentOfType<KtNamedFunction>(strict = false)
  while (function != null && !function.isHandler(includeShell, includeMessaging)) {
    function = function.getParentOfType<KtNamedFunction>(strict = true)
  }
  function ?: return null
  val shell = function.isShellCommand()
  val named = function.valueParameters.filter { it.name != null }
  val uploads =
      named
          .filterNot { shell }
          .filter {
            it.typeReference?.text?.substringAfterLast('.')?.trimEnd('?') in MULTIPART_TYPES
          }
          .mapNotNullTo(mutableSetOf()) { it.name }
  val parameters = function.userInputParameters().mapNotNullTo(mutableSetOf()) { it.name }
  parameters -= uploads
  return UserInput(parameters, uploads).apply { propagateThrough(function) }
}

/** `true` for `FilenameUtils.getName(x)`, `Paths.get(x).fileName` and `File(x).name`. */
internal fun KtExpression.isFileNameReduction(): Boolean =
    when (this) {
      is KtDotQualifiedExpression,
      is KtSafeQualifiedExpression ->
          selectorName in FILENAME_ONLY_PROPERTIES ||
              selectorName == "name" && receiverCall()?.calleeName == "File" ||
              selectorName == "getName" && receiverText() == "FilenameUtils"
      else -> false
    }

internal fun KtExpression.receiverCall(): KtCallExpression? =
    ((this as? KtDotQualifiedExpression)?.receiverExpression
        ?: (this as? KtSafeQualifiedExpression)?.receiverExpression)
        as? KtCallExpression

internal fun KtExpression.receiverText(): String? =
    ((this as? KtDotQualifiedExpression)?.receiverExpression
            ?: (this as? KtSafeQualifiedExpression)?.receiverExpression)
        ?.text

private fun KtNamedFunction.isHandler(includeShell: Boolean, includeMessaging: Boolean): Boolean =
    hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) ||
        includeShell && isShellCommand() ||
        includeMessaging && isMessagingHandler()
