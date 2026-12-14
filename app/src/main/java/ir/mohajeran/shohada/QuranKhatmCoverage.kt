package ir.mohajeran.shohada

/** Tracks unique mushaf page coverage for one local khatm cycle. */
internal object QuranKhatmCoverage {
    const val PAGE_COUNT = 604

    data class Update(
        val coveredPages: Set<Int>,
        val newlyCoveredPages: Int,
        val completed: Boolean
    )

    fun addRange(existing: Set<Int>, fromPage: Int, toPage: Int): Update {
        require(fromPage in 1..PAGE_COUNT) { "Start page is outside the mushaf" }
        require(toPage in 1..PAGE_COUNT) { "End page is outside the mushaf" }
        require(fromPage <= toPage) { "Start page must not exceed end page" }

        val updated = existing.filter { it in 1..PAGE_COUNT }.toMutableSet()
        val before = updated.size
        updated.addAll(fromPage..toPage)
        val newlyCovered = updated.size - before
        val completed = updated.size == PAGE_COUNT
        return Update(
            coveredPages = if (completed) emptySet() else updated,
            newlyCoveredPages = newlyCovered,
            completed = completed
        )
    }
}
