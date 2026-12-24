package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * `true` if the file of this element imports a class or package that equals one of the [packages]
 * or lies below it. For example, `javax.script` matches `import javax.script.ScriptEngine` and
 * `import javax.script.*`. Use it to limit generic method names to the library they belong to.
 */
@InternalSecurityScannerApi
fun KtElement.importsAnyOf(vararg packages: String): Boolean =
    containingKtFile.importDirectives
        .mapNotNull { it.importedFqName?.asString() }
        .any { imported -> packages.any { imported == it || imported.startsWith("$it.") } }

/**
 * The literal text and non-constant parts of the expression after one local `val` step. It is
 * `null` if the expression has no dynamic parts (a constant, or a plain reference).
 */
@InternalSecurityScannerApi
fun KtExpression.dynamicSourceParts(): StringParts? = resolveLocalValue().dynamicStringParts()

/**
 * If the expression is `Wrapper(x)` for one of the [wrappers] (for example `StringReader(x)`), the
 * wrapped argument. Otherwise, the expression itself.
 */
@InternalSecurityScannerApi
fun KtExpression.unwrapConstructorCall(wrappers: Set<String>): KtExpression {
  val expression = unwrapParentheses()
  return if (expression is KtCallExpression && expression.calleeName in wrappers) {
    expression.argument(0) ?: expression
  } else {
    expression
  }
}

/**
 * `true` if a call to one of [factories] creates the receiver of this call. The call can be inline
 * (`GroovyShell().evaluate(x)`) or through a property of the file that the call initializes (`val
 * shell = GroovyShell()`).
 */
@InternalSecurityScannerApi
fun KtCallExpression.receiverCreatedBy(factories: Set<String>): Boolean {
  val name = receiverName
  return name != null &&
      (name in factories ||
          containingKtFile
              .collectDescendantsOfType<KtProperty> { it.name == name }
              .any { it.initializer?.isCallTo(factories) == true })
}
