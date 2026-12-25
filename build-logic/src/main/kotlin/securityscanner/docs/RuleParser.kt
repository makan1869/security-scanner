package securityscanner.docs

/** One option of a rule: declared with `@Configuration`, listed in `config.yml`, or both. */
data class RuleOption(val name: String, val default: String?, val description: String?)

/** A rule as found in the sources and the module's `config.yml`. */
data class RuleDoc(
    val name: String,
    val categoryKey: String,
    val description: String,
    val prose: List<String>,
    val noncompliant: List<String>,
    val compliant: List<String>,
    val options: List<RuleOption>,
    val sourcePath: String,
    val configIndex: Int,
)

/** An OWASP category parsed from `OwaspCategory.kt`. */
data class Category(val key: String, val code: String, val title: String, val url: String)

/** A config.yml entry: option name to its rendered default, in file order. */
class ConfigEntry(val values: Map<String, String>)

/** Plain string/regex parsing of the rule sources. It is tolerant and has no dependencies. */
object RuleParser {
  private val CLASS_RE = Regex("""(?m)^[ \t]*(?:\w+[ \t]+)*class\s+(\w+)\s*\(\s*config\s*:\s*Config\s*\)\s*:\s*SecurityRule\(""")
  private val STRING_RE = Regex(""""((?:[^"\\]|\\.)*)"""")
  private val OPTION_RE = Regex("""@Configuration\(""")
  private val OPTION_DECL_RE = Regex("""^\s*(?:private\s+|internal\s+)?val\s+(\w+)\s*:""")
  private val CATEGORY_RE =
      Regex("""(A\d\d)\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,?\s*\)""")
  private val URL_RE = Regex("""URI\("([^"$]*)\$\w*slug([^"]*)"\)""")

  fun parseCategories(source: String): List<Category> {
    val url = URL_RE.find(source)
    val prefix = url?.groupValues?.get(1) ?: "https://owasp.org/Top10/2025/"
    val suffix = url?.groupValues?.get(2) ?: "/"
    return CATEGORY_RE.findAll(source)
        .map { Category(it.groupValues[1], it.groupValues[2], it.groupValues[3], "$prefix${it.groupValues[4]}$suffix") }
        .toList()
  }

  /** Names of the rule classes in a file, without full parsing. */
  fun ruleNames(source: String): List<String> = CLASS_RE.findAll(source).map { it.groupValues[1] }.toList()

  /** Returns the index just after the parenthesis that matches the one at [open]. It skips strings. */
  private fun matchingParen(text: String, open: Int): Int {
    var depth = 0
    var i = open
    while (i < text.length) {
      when (text[i]) {
        '"' -> i = skipString(text, i)
        '(' -> depth++
        ')' -> {
          depth--
          if (depth == 0) return i + 1
        }
      }
      i++
    }
    return text.length
  }

  private fun skipString(text: String, start: Int): Int {
    var i = start + 1
    while (i < text.length && text[i] != '"') {
      if (text[i] == '\\') i++
      i++
    }
    return i
  }

  private fun unescape(raw: String): String =
      Regex("""\\(.)""").replace(raw) {
        when (val c = it.groupValues[1]) {
          "n" -> " "
          "t" -> " "
          else -> c
        }
      }

  private fun joinStrings(text: String): String =
      STRING_RE.findAll(text).joinToString("") { unescape(it.groupValues[1]) }

  fun parseRules(source: String, sourcePath: String, configs: Map<String, ConfigEntry>): List<RuleDoc> {
    val matches = CLASS_RE.findAll(source).toList()
    return matches.mapIndexed { index, match ->
      val name = match.groupValues[1]
      val open = match.range.last
      val close = matchingParen(source, open)
      val args = source.substring(open + 1, close - 1)
      val category = Regex("""OwaspCategory\.(A\d\d)""").find(args)?.groupValues?.get(1) ?: "A00"
      val afterCategory = args.substringAfter("OwaspCategory.$category", "")
      val description = joinStrings(afterCategory)
      val classEnd = matches.getOrNull(index + 1)?.range?.first ?: source.length
      val doc = kdocBefore(source.substring(0, match.range.first))
      val sections = splitKdoc(doc)
      RuleDoc(
          name = name,
          categoryKey = category,
          description = description,
          prose = sections.prose,
          noncompliant = sections.noncompliant,
          compliant = sections.compliant,
          options = emptyList(),
          sourcePath = sourcePath,
          configIndex = -1,
      ).let { rule ->
        val declared = parseOptions(source.substring(close, classEnd))
        rule.copy(options = declared)
      }
    }
  }

  private fun parseOptions(classBody: String): List<RuleOption> =
      OPTION_RE.findAll(classBody)
          .mapNotNull { m ->
            val open = m.range.last
            val close = matchingParen(classBody, open)
            val text = joinStrings(classBody.substring(open + 1, close - 1))
            val decl = OPTION_DECL_RE.find(classBody.substring(close))
            decl?.let { RuleOption(it.groupValues[1], null, text) }
          }
          .toList()

  private fun kdocBefore(prefix: String): String? {
    val end = prefix.lastIndexOf("*/")
    if (end < 0) return null
    val between = prefix.substring(end + 2).replace(Regex("""@\w+(\([^)]*\))?"""), "")
    if (between.isNotBlank()) return null
    val start = prefix.lastIndexOf("/**", end)
    return if (start < 0) null else prefix.substring(start + 3, end)
  }

  private class Sections(val prose: List<String>, val noncompliant: List<String>, val compliant: List<String>)

  private fun splitKdoc(doc: String?): Sections {
    if (doc == null) return Sections(emptyList(), emptyList(), emptyList())
    val lines = doc.lines().map { it.replace(Regex("""^\s*\*? ?"""), "").trimEnd() }
    val proseLines = mutableListOf<String>()
    val non = mutableListOf<String>()
    val comp = mutableListOf<String>()
    var label: String? = null
    var i = 0
    while (i < lines.size) {
      val line = lines[i]
      val trimmed = line.trim()
      when {
        trimmed.startsWith("@") && label == null && proseLines.isNotEmpty() && trimmed.matches(Regex("""@(property|param|constructor|see|since|author)\b.*""")) -> Unit
        trimmed.equals("Noncompliant:", true) -> label = "non"
        trimmed.equals("Compliant:", true) -> label = "comp"
        trimmed.startsWith("```") -> {
          val code = mutableListOf<String>()
          i++
          while (i < lines.size && !lines[i].trim().startsWith("```")) code.add(lines[i++])
          val target = when (label) {
            "non" -> non
            "comp" -> comp
            else -> null
          }
          if (target != null) {
            target.add(code.joinToString("\n"))
          } else {
            proseLines.add(trimmed)
            proseLines.addAll(code)
            proseLines.add("```")
          }
          label = null
        }
        else -> proseLines.add(line)
      }
      i++
    }
    return Sections(reflow(proseLines), non, comp)
  }

  private val LIST_RE = Regex("""^\s*(?:[-*]|\d+[.)])\s+""")

  /** Joins wrapped lines into paragraphs. It keeps lists and fenced code blocks line by line. */
  fun reflow(lines: List<String>): List<String> {
    val out = mutableListOf<String>()
    val para = StringBuilder()
    var paraIsList = false
    var lastWasList = false

    fun flush() {
      if (para.isEmpty()) return
      if (out.isNotEmpty() && !(paraIsList && lastWasList)) out.add("")
      out.add(para.toString())
      lastWasList = paraIsList
      para.clear()
    }
    var i = 0
    while (i < lines.size) {
      val line = lines[i]
      when {
        line.trim().startsWith("```") -> {
          flush()
          if (out.isNotEmpty()) out.add("")
          out.add(line.trim())
          i++
          while (i < lines.size && !lines[i].trim().startsWith("```")) out.add(lines[i++])
          out.add("```")
          lastWasList = false
        }
        line.isBlank() -> flush()
        LIST_RE.containsMatchIn(line) -> {
          flush()
          para.append(line.trim())
          paraIsList = true
        }
        else -> {
          if (para.isEmpty()) paraIsList = false else para.append(' ')
          para.append(line.trim())
        }
      }
      i++
    }
    flush()
    return out
  }

  /** Parses the module `config.yml`: rule set id, then rules in file order. */
  fun parseConfig(text: String): Pair<String, LinkedHashMap<String, ConfigEntry>> {
    var ruleSet = ""
    val rules = LinkedHashMap<String, ConfigEntry>()
    var current: MutableMap<String, String>? = null
    var currentList: Pair<String, MutableList<String>>? = null

    fun closeList() {
      currentList?.let { (key, items) -> current?.put(key, items.joinToString("\u0000")) }
      currentList = null
    }
    for (raw in text.lines()) {
      if (raw.isBlank() || raw.trimStart().startsWith("#")) continue
      val indent = raw.length - raw.trimStart().length
      val line = raw.trim()
      when {
        indent == 0 -> ruleSet = line.removeSuffix(":")
        indent == 2 && line.endsWith(":") -> {
          closeList()
          val map = LinkedHashMap<String, String>()
          current = map
          rules[line.removeSuffix(":")] = ConfigEntry(map)
        }
        indent == 2 -> {
          closeList()
          current = null
          val key = line.substringBefore(":").trim()
          if (key == "active") rules["\u0000module"] = ConfigEntry(mapOf("active" to line.substringAfter(":").trim()))
        }
        line.startsWith("- ") -> currentList?.second?.add(unquote(line.removePrefix("- ").trim()))
        else -> {
          closeList()
          val key = line.substringBefore(":").trim()
          val value = line.substringAfter(":").trim()
          when {
            value.isEmpty() -> currentList = key to mutableListOf()
            value.startsWith("[") ->
                current?.put(key, splitInline(value.removePrefix("[").removeSuffix("]")).joinToString("\u0000"))
            else -> current?.put(key, unquote(value))
          }
        }
      }
    }
    closeList()
    return ruleSet to rules
  }

  private fun unquote(value: String): String =
      if (value.length >= 2 && (value.first() == '\'' && value.last() == '\'' || value.first() == '"' && value.last() == '"'))
          value.substring(1, value.length - 1).let { if (value.first() == '\'') it.replace("''", "'") else it }
      else value

  private fun splitInline(text: String): List<String> {
    val items = mutableListOf<String>()
    val cur = StringBuilder()
    var quote: Char? = null
    for (c in text) {
      when {
        quote != null -> {
          cur.append(c)
          if (c == quote) quote = null
        }
        c == '\'' || c == '"' -> {
          quote = c
          cur.append(c)
        }
        c == ',' -> {
          items.add(unquote(cur.toString().trim()))
          cur.clear()
        }
        else -> cur.append(c)
      }
    }
    if (cur.isNotBlank()) items.add(unquote(cur.toString().trim()))
    return items
  }
}
