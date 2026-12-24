package nl.makan1869.securityscanner.quarkus.accesscontrol

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import nl.makan1869.securityscanner.quarkus.isMessagingHandler
import nl.makan1869.securityscanner.quarkus.isRequestHandler
import nl.makan1869.securityscanner.quarkus.typeName
import nl.makan1869.securityscanner.quarkus.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private const val FILE_UPLOAD_TYPE = "FileUpload"
private val UPLOAD_FILENAME_MEMBERS = setOf("fileName")
private val FILENAME_ONLY_PROPERTIES = setOf("fileName")

/**
 * User-controlled values inside a Quarkus request handler: the request-bound parameters, the file
 * names of uploaded files, and local values derived from them.
 */
internal class UserInput(parameters: Set<String>, private val uploads: Set<String>) {
  private val names = parameters.toMutableSet()

  /**
   * Registers local `val`s whose initializer is user input, in source order. Initializers matching
   * [skip] are not propagated, because they are reported on their own.
   */
  fun propagateThrough(function: KtNamedFunction, skip: (KtExpression) -> Boolean) {
    function.collectDescendantsOfType<KtProperty>().forEach { property ->
      val name = property.name
      val initializer = property.initializer
      if (name != null && initializer != null && isDerived(initializer, skip)) names += name
    }
  }

  private fun isDerived(initializer: KtExpression, skip: (KtExpression) -> Boolean): Boolean =
      !skip(initializer) && isTainted(initializer)

  /**
   * `true` if [element] references user input, ignoring parts that are reduced to a plain file name
   * (`FilenameUtils.getName(x)`, `Paths.get(x).fileName`, `File(x).name`).
   */
  fun isTainted(element: PsiElement): Boolean =
      when {
        element is KtExpression && element.isUploadFileName() -> true
        element is KtExpression && element.isFileNameReduction() -> false
        element is KtNameReferenceExpression ->
            element.isVariableReference() && element.text in names
        else -> element.children.any { isTainted(it) }
      }

  private fun KtExpression.isUploadFileName(): Boolean {
    val receiver =
        (this as? KtDotQualifiedExpression)?.receiverExpression
            ?: (this as? KtSafeQualifiedExpression)?.receiverExpression
            ?: return false
    return selectorName in UPLOAD_FILENAME_MEMBERS &&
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
 * The user input available at this element, or `null` when the element is not inside a Quarkus
 * request handler (a JAX-RS resource method or Reactive Routes handler). [skip] selects local
 * initializers that must not be treated as derived user input. With [includeMessaging], GraphQL
 * operations and WebSocket message handlers count as handlers too. Rules about the HTTP response
 * keep this flag off.
 */
internal fun PsiElement.handlerUserInput(
    includeMessaging: Boolean = false,
    skip: (KtExpression) -> Boolean = { false },
): UserInput? {
  var function = getParentOfType<KtNamedFunction>(strict = false)
  while (function != null && !function.isHandler(includeMessaging)) {
    function = function.getParentOfType<KtNamedFunction>(strict = true)
  }
  function ?: return null
  val uploads =
      function.valueParameters
          .filter { it.typeName == FILE_UPLOAD_TYPE }
          .mapNotNullTo(mutableSetOf()) { it.name }
  val parameters = function.userInputParameterNames() - uploads
  return UserInput(parameters, uploads).apply { propagateThrough(function, skip) }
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

private fun KtExpression.receiverCall(): KtCallExpression? =
    ((this as? KtDotQualifiedExpression)?.receiverExpression
        ?: (this as? KtSafeQualifiedExpression)?.receiverExpression)
        as? KtCallExpression

private fun KtExpression.receiverText(): String? =
    ((this as? KtDotQualifiedExpression)?.receiverExpression
            ?: (this as? KtSafeQualifiedExpression)?.receiverExpression)
        ?.text

private fun KtNamedFunction.isHandler(includeMessaging: Boolean): Boolean =
    isRequestHandler() || includeMessaging && isMessagingHandler()
