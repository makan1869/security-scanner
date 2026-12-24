package nl.makan1869.securityscanner.rules.injection

import org.jetbrains.kotlin.psi.KtExpression

/**
 * A string built from literal text and non-constant parts.
 *
 * @property literal the concatenated literal text.
 * @property dynamic the parts that are not constants.
 */
internal class StringParts(val literal: String, val dynamic: List<KtExpression>)
