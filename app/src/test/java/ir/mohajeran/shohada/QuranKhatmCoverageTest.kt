package ir.mohajeran.shohada

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QuranKhatmCoverageTest {
    @Test
    fun countsOnlyPreviouslyUncoveredPages() {
        val first = QuranKhatmCoverage.addRange(emptySet(), 1, 100)
        assertEquals(100, first.newlyCoveredPages)
        assertEquals(100, first.coveredPages.size)
        assertFalse(first.completed)

        val second = QuranKhatmCoverage.addRange(first.coveredPages, 80, 120)
        assertEquals(20, second.newlyCoveredPages)
        assertEquals(120, second.coveredPages.size)
        assertFalse(second.completed)
    }

    @Test
    fun completesOnlyAfterAll604UniquePagesAreCovered() {
        val first = QuranKhatmCoverage.addRange(emptySet(), 1, 300)
        val second = QuranKhatmCoverage.addRange(first.coveredPages, 301, 604)
        assertEquals(304, second.newlyCoveredPages)
        assertTrue(second.completed)
        assertTrue(second.coveredPages.isEmpty())
    }

    @Test
    fun duplicateFullRangeDoesNotCompleteSecondKhatm() {
        val first = QuranKhatmCoverage.addRange(emptySet(), 1, 604)
        assertTrue(first.completed)
        val next = QuranKhatmCoverage.addRange(first.coveredPages, 1, 10)
        assertFalse(next.completed)
        assertEquals(10, next.coveredPages.size)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsReversedRange() {
        QuranKhatmCoverage.addRange(emptySet(), 20, 10)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsPageOutsideMushaf() {
        QuranKhatmCoverage.addRange(emptySet(), 1, 605)
    }
}
