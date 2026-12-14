package ir.mohajeran.shohada

import java.time.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Test

class DailyQuranScheduleTest {
    @Test
    fun firstAndLastVerseAddressesAreCorrect() {
        assertEquals(
            DailyQuranSchedule.VerseAddress(1, 1, 1),
            DailyQuranSchedule.addressForGlobalIndex(0)
        )
        assertEquals(
            DailyQuranSchedule.VerseAddress(7, 1, 7),
            DailyQuranSchedule.addressForGlobalIndex(6)
        )
        assertEquals(
            DailyQuranSchedule.VerseAddress(8, 2, 1),
            DailyQuranSchedule.addressForGlobalIndex(7)
        )
        assertEquals(
            DailyQuranSchedule.VerseAddress(6236, 114, 6),
            DailyQuranSchedule.addressForGlobalIndex(6235)
        )
    }

    @Test
    fun dailyScheduleAdvancesAndWrapsAfterCompleteQuran() {
        val firstDay = DailyQuranSchedule.BASE_DATE
        assertEquals(0, DailyQuranSchedule.globalIndex(firstDay))
        assertEquals(1, DailyQuranSchedule.globalIndex(firstDay.plusDays(1)))
        assertEquals(
            0,
            DailyQuranSchedule.globalIndex(firstDay.plusDays(DailyQuranSchedule.TOTAL_VERSES.toLong()))
        )
        assertEquals(
            DailyQuranSchedule.addressFor(firstDay),
            DailyQuranSchedule.addressFor(firstDay.plusDays(DailyQuranSchedule.TOTAL_VERSES.toLong()))
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsVerseIndexOutsideMushaf() {
        DailyQuranSchedule.addressForGlobalIndex(DailyQuranSchedule.TOTAL_VERSES)
    }
}
