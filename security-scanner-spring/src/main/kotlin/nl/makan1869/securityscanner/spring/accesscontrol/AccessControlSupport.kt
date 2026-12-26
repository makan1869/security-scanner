package nl.makan1869.securityscanner.spring.accesscontrol

import com.intellij.psi.PsiElement
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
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
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

private val MULTIPART_TYPES = setOf("MultipartFile", "FilePart")
private val UPLOAD_FILENAME_PROPERTIES = setOf("originalFilename", "filename")
private val FILENAME_ONLY_PROPERTIES = setOf("fileName")
private val EXPAND_CALLS = setOf("buildAndExpand", "expand")
private val ABSOLUTE_BUILDER_FACTORIES = setOf("fromUriString", "fromHttpUrl", "fromUri")
private val HOST_CHANGING_CALLS =
    setOf("host", "scheme", "port", "userInfo", "uri", "uriComponents", "schemeSpecificPart")
private val FIXED_HOST_TEMPLATE = Regex("""^https?://[^/{}]+(/.*)?$""")

/**
 * User-controlled values inside a Spring request handler: the handler's request-bound parameters,
 * the file names of uploaded files, and local values derived from them. With
 * [ignoresFixedHostExpansion], input that only expands a URI template with a fixed host does not
 * count. Only rules about the target host use this option, for example `OpenRedirect`.
 */
internal class UserInput(
    parameters: Set<String>,
    private val uploads: Set<String>,
    private val ignoresFixedHostExpansion: Boolean = false,
) {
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
   * `true` if [element] references user input, ignoring parts that the code reduces to a plain file
   * name (`FilenameUtils.getName(x)`, `Paths.get(x).fileName`, `File(x).name`).
   */
  fun isTainted(element: PsiElement): Boolean =
      when {
        element is KtExpression && element.isFileNameReduction() -> false
        ignoresFixedHostExpansion &&
            element is KtCallExpression &&
            element.isFixedHostExpansion() -> false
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
 * The user input at this element, or `null` outside a Spring request handler (a function with a
 * request mapping annotation). With [includeShell], Spring Shell commands also count as handlers.
 * All their parameters are user input. With [includeMessaging], Spring for GraphQL and STOMP
 * message handlers count as well. Rules about the HTTP response keep both flags off.
 */
internal fun PsiElement.handlerUserInput(
    includeShell: Boolean = false,
    includeMessaging: Boolean = false,
    ignoresFixedHostExpansion: Boolean = false,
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
  return UserInput(parameters, uploads, ignoresFixedHostExpansion).apply {
    propagateThrough(function)
  }
}

/**
 * `true` for `buildAndExpand(..)` or `expand(..)` on a `UriComponentsBuilder` chain that starts
 * with an absolute template. A literal or interpolated template must have a fixed host. No call in
 * the chain may change the host, the port, the user info or the scheme. The arguments then fill
 * only the path, query or fragment.
 */
internal fun KtCallExpression.isFixedHostExpansion(): Boolean {
  if (calleeName !in EXPAND_CALLS) return false
  val calls =
      generateSequence((parent as? KtDotQualifiedExpression)?.receiverExpression) {
            (it as? KtDotQualifiedExpression)?.receiverExpression
          }
          .mapNotNull { (it as? KtDotQualifiedExpression)?.selectorExpression as? KtCallExpression }
          .toList()
  val factoryIndex = calls.indexOfFirst { it.calleeName in ABSOLUTE_BUILDER_FACTORIES }
  val template = calls.getOrNull(factoryIndex)?.argument(0)
  // An interpolated template such as "$scheme://{host}/x" is examined by its text.
  val literal =
      template?.constantStringValue()
          ?: (template as? KtStringTemplateExpression)?.text?.removeSurrounding("\"")
  return template != null &&
      calls.take(factoryIndex).none { it.calleeName in HOST_CHANGING_CALLS } &&
      (literal == null || FIXED_HOST_TEMPLATE.matches(literal))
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
