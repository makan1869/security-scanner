package nl.makan1869.securityscanner.core.accesscontrol

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.archiveNameSinks
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports archive entry names that the code uses to build a file path ("Zip Slip"). An entry name
 * can contain `../`. A file that the code writes to such a path leaves the target directory. An
 * attacker can use this to overwrite any file that the application can write.
 *
 * The rule examines entries from `ZipFile.entries()`, `getNextEntry()`, `getNextZipEntry()`,
 * `getNextTarEntry()` and `ZipFile.stream()`. It also examines loop and lambda variables over these
 * entries, and parameters of a type such as `ZipEntry`. It reports `File(dir, name)`,
 * `dir.resolve(name)`, `Paths.get(dir, name)` and `Path.of(...)`. It does not report a function
 * that normalizes the path and also checks containment with `startsWith(`. It does not report a
 * name that `FilenameUtils.getName` or `File(name).name` reduces. See the OWASP File Upload Cheat
 * Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * fun unzip(zip: ZipInputStream, dir: File) {
 *   var entry = zip.nextEntry
 *   while (entry != null) {
 *     val target = File(dir, entry.name)
 *     entry = zip.nextEntry
 *   }
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun unzip(zip: ZipInputStream, dir: File) {
 *   var entry = zip.nextEntry
 *   while (entry != null) {
 *     val target = File(dir, entry.name).canonicalFile
 *     require(target.path.startsWith(dir.canonicalPath + File.separator))
 *     entry = zip.nextEntry
 *   }
 * }
 * ```
 */
class ZipSlip(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Do not let archive entry names leave the target directory.",
    ) {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (function.getParentOfType<KtNamedFunction>(strict = true) != null) return
    if (!function.hasArchiveContext() || function.containsContainmentCheck()) return
    function.archiveNameSinks().forEach {
      report(
          it,
          "An archive entry name is part of a file path. Resolve the path. " +
              "Then make sure that it starts with the target directory. " +
              "Alternatively, reduce the name with FilenameUtils.getName.",
      )
    }
  }

  private fun PsiElement.hasArchiveContext(): Boolean =
      containingFile.text.let { text -> ARCHIVE_MARKERS.any { it in text } }

  private fun PsiElement.containsContainmentCheck(): Boolean {
    val text = text
    val normalised =
        "normalize()" in text ||
            "canonicalPath" in text ||
            "canonicalFile" in text ||
            "getCanonical" in text ||
            "toRealPath(" in text
    return normalised && "startsWith(" in text
  }

  private companion object {
    val ARCHIVE_MARKERS =
        listOf(
            "ZipFile",
            "ZipInputStream",
            "ZipEntry",
            "JarFile",
            "JarInputStream",
            "ZipArchive",
            "TarArchive",
            "ArchiveInputStream",
            "ArchiveEntry",
            "java.util.zip",
            "java.util.jar",
        )
  }
}
