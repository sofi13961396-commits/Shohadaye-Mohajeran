package ir.mohajeran.shohada

import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Stable daily assignment for the complete Quran, in mushaf order.
 *
 * This schedule only calculates which verse belongs to a date. It does NOT
 * contain Quran text or Persian translation; those must be loaded from a
 * separately verified, licensed dataset before the full feature is enabled.
 */
object DailyQuranSchedule {
    const val TOTAL_VERSES = 6236
    val BASE_DATE: LocalDate = LocalDate.of(2026, 1, 1)

    // Verse counts for surahs 1..114 in the standard Hafs/Kufi numbering.
    private val verseCounts = intArrayOf(
        7,286,200,176,120,165,206,75,129,109,123,111,43,52,99,128,111,110,98,135,
        112,78,118,64,77,227,93,88,69,60,34,30,73,54,45,83,182,88,75,85,
        54,53,89,59,37,35,38,29,18,45,60,49,62,55,78,96,29,22,24,13,
        14,11,11,18,12,12,30,52,52,44,28,28,20,56,40,31,50,40,46,42,
        29,19,36,25,22,17,19,26,30,20,15,21,11,8,8,19,5,8,8,11,
        11,8,3,9,5,4,7,3,6,3,5,4,5,6
    )

    init {
        require(verseCounts.size == 114) { "Quran must contain 114 surahs" }
        require(verseCounts.sum() == TOTAL_VERSES) {
            "Verse-count table must total $TOTAL_VERSES, got ${verseCounts.sum()}"
        }
    }

    data class VerseAddress(
        val globalNumber: Int,
        val surahNumber: Int,
        val verseNumber: Int
    )

    /** Returns a 0-based position in the 6,236-verse sequence for [date]. */
    fun globalIndex(date: LocalDate): Int {
        val days = ChronoUnit.DAYS.between(BASE_DATE, date)
        return Math.floorMod(days, TOTAL_VERSES.toLong()).toInt()
    }

    /** Resolves a date to its surah and verse number, without inventing text. */
    fun addressFor(date: LocalDate): VerseAddress = addressForGlobalIndex(globalIndex(date))

    fun addressForGlobalIndex(index: Int): VerseAddress {
        require(index in 0 until TOTAL_VERSES) { "Verse index out of range: $index" }
        var remaining = index
        for (surahIndex in verseCounts.indices) {
            val count = verseCounts[surahIndex]
            if (remaining < count) {
                return VerseAddress(
                    globalNumber = index + 1,
                    surahNumber = surahIndex + 1,
                    verseNumber = remaining + 1
                )
            }
            remaining -= count
        }
        error("Unreachable: verse index was validated")
    }
}
