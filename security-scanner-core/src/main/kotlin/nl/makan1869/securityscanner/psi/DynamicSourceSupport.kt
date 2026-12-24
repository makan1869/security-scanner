package nl.makan1869.securityscanner.psi

import nl.makan1869.securityscanner.InternalSecurityScannerApi
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * `true` if the file of this element imports a class or package that equals one of the [packages]
 * or lies below it, e.g. `javax.script` matches `import javax.script.ScriptEngine` and `import
 * javax.script.*`. Used to gate generic method names on the library they belong to.
 */
@InternalSecurityScannerApi
fun KtElement.importsAnyOf(vararg packages: String): Boolean =
    containingKtFile.importDirectives
        .mapNotNull { it.importedFqName?.asString() }
        .any { imported -> packages.any { imported == it || imported.startsWith("$it.") } }

/**
 * The literal text and non-constant parts of the expression after one local `val` hop, or `null` if
 * it is not built from dynamic parts (a constant, or a plain reference).
 */
@InternalSecurityScannerApi
fun KtExpression.dynamicSourceParts(): StringParts? = resolveLocalValue().dynamicStringParts()

/**
 * If the expression is `Wrapper(x)` for one of the [wrappers] (for example `StringReader(x)`), the
 * wrapped argument; otherwise the expression itself.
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
 * `true` if the receiver of this call is created by a call to one of [factories], either inline
 * (`GroovyShell().evaluate(x)`) or through a property of the file initialised with it (`val shell =
 * GroovyShell()`).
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
