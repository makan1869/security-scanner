package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.isUnescapedUserPattern
import nl.makan1869.securityscanner.psi.regexPatternExpression
import nl.makan1869.securityscanner.spring.accesscontrol.handlerUserInput
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports regular expressions that user input defines inside a Spring handler. The handler can be a
 * request handler, a Spring for GraphQL handler, a STOMP message handler or a Spring Shell command.
 * The rule examines `Regex(x)`, `x.toRegex()`, `Pattern.compile(x)`, `Pattern.matches(x, ..)` and
 * `text.matches(x)` on a `String`. An attacker can send a pattern with catastrophic backtracking
 * (ReDoS) and use all CPU time. The pattern can also expose data.
 *
 * Match the input as text with `Regex.escape(x)`, `Pattern.quote(x)` or `RegexOption.LITERAL`. The
 * rule does not report user input that is the subject of a match. See the OWASP Denial of Service
 * Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * @GetMapping("/search")
 * fun search(@RequestParam q: String) = items.filter { Regex(q).containsMatchIn(it) }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @GetMapping("/search")
 * fun search(q: String) = items.filter { Regex(Regex.escape(q)).containsMatchIn(it) }
 * ```
 */
class RegexInjection(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "Do not take regular expression patterns from user input.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val pattern = expression.regexPatternExpression() ?: return
    val userInput =
        expression.handlerUserInput(includeShell = true, includeMessaging = true) ?: return
    if (pattern.isUnescapedUserPattern(userInput::isTainted)) {
      report(
          expression,
          "The code builds a regular expression from user input. " +
              "This allows denial of service (ReDoS). " +
              "Escape the value with Regex.escape or Pattern.quote. " +
              "Alternatively, use RegexOption.LITERAL.",
      )
    }
  }
}
