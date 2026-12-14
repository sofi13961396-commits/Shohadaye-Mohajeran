package ir.mohajeran.shohada

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MartyrCatalogTest {
    @Test
    fun catalogContainsExactlyFiftyEightDistinctNames() {
        assertEquals(58, martyrNames.size)
        assertEquals(58, martyrNames.distinct().size)
    }

    @Test
    fun persianDigitPreferenceFormatsVisibleCounters() {
        assertEquals("۵۸", displayDigits("58", true))
        assertEquals("58", displayDigits("58", false))
    }

    @Test
    fun catalogPreservesKnownBoundaryEntriesAndSpecialNames() {
        assertEquals("سید جواد موسوی", martyrNames.first())
        assertEquals("مهدی جمعه", martyrNames.last())
        assertTrue("حسن صوفی" in martyrNames)
        assertTrue("محمدتقی ترکمنی" in martyrNames)
        assertTrue("محمد الوندی" in martyrNames)
        assertTrue("مصطفی قنبری" in martyrNames)
        assertTrue("غدیر جمشیدی" in martyrNames)
    }
}
