package ir.mohajeran.shohada

import org.junit.Assert.assertTrue
import org.junit.Test

class MartyrContentTest {
    @Test
    fun everyCatalogEntryHasNonEmptyBiographyAndMemorialContent() {
        martyrNames.forEachIndexed { index, name ->
            val martyr = Martyr("SH-%03d".format(index + 1), name)
            val biography = martyrInformation(martyr)
            val memorial = martyrMemorialNote(martyr)

            assertTrue("$name must have biography text", biography.isNotBlank())
            assertTrue("$name biography must not be a one-line placeholder", biography.length >= 50)
            assertTrue("$name memorial text must include the martyr's name", memorial.contains(name))
            assertTrue("$name memorial text must clarify its editorial nature",
                memorial.contains("جایگزین زندگی‌نامه"))
        }
    }

    @Test
    fun sharedSurnamesDoNotCreateUnverifiedSiblingClaims() {
        val names = listOf(
            "مهدی جمعه", "مجید جمعه",
            "یدالله زارعی", "مهدی زارعی",
            "علی اسماعیلی", "صفدر اسماعیلی"
        )
        names.forEach { name ->
            val martyr = Martyr("TEST", name)
            assertTrue(
                "$name must not be assigned an unverified sibling relationship",
                !martyrInformation(martyr).contains("برادر شهید")
            )
        }
        listOf("یدالله زارعی", "مهدی زارعی", "فرضعلی زارعی", "نایب‌علی زارعی").forEach { name ->
            assertTrue(
                "$name disambiguation must not infer kinship from surname",
                martyrNameDisambiguation(name).contains("نسبت خانوادگی")
            )
        }
    }

    @Test
    fun leaderQuoteIsClearlyAttributedAsGeneralStatement() {
        val martyr = Martyr("SH-001", martyrNames.first())
        val quote = martyrLeaderQuote(martyr)

        assertTrue(quote.contains("شهیدان، امروز هم ما را در این راه نگه داشته‌اند"))
        assertTrue(quote.contains("۳ بهمن ۱۴۰۲"))
        assertTrue(quote.contains("نه نقل‌قولی اختصاصی"))
        assertTrue(quote.contains("https://khameneiarchive.com/speech-2340"))
    }
}
