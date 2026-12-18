package ir.mohajeran.shohada

import org.junit.Assert.assertEquals
import org.junit.Test

class BackupKeyDerivationTest {
    @Test
    fun encryptedBackupIncludesPrayerCityAndCachedTimesPreferences() {
        org.junit.Assert.assertTrue("prayer_times_settings" in memorialBackupPreferenceFiles)
        org.junit.Assert.assertTrue("memorial_settings" in memorialBackupPreferenceFiles)
        org.junit.Assert.assertTrue("martyr_favorites" in memorialBackupPreferenceFiles)
        org.junit.Assert.assertTrue("quran_khatm_local" in memorialBackupPreferenceFiles)
    }

    @Test
    fun matchesPbkdf2HmacSha256KnownVector() {
        val actual = BackupKeyDerivation.derive(
            password = "password",
            salt = "salt".toByteArray(Charsets.UTF_8),
            iterations = 1,
            keyBytes = 32
        )
        assertEquals(
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            actual.joinToString("") { "%02x".format(it) }
        )
    }

    @Test
    fun handlesUtf8PasswordsAndMultipleIterations() {
        val actual = BackupKeyDerivation.derive(
            password = "رمزآزمایشی",
            salt = ByteArray(16) { it.toByte() },
            iterations = 2,
            keyBytes = 32
        )
        assertEquals(
            "f85051176a5ae71a32fc2fb2c95b2f59d5346ef08ca250b754706e38b19e91ec",
            actual.joinToString("") { "%02x".format(it) }
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsZeroIterations() {
        BackupKeyDerivation.derive("password", byteArrayOf(1), 0, 32)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsEmptySalt() {
        BackupKeyDerivation.derive("password", byteArrayOf(), 1, 32)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsKeyLongerThanSha256Digest() {
        BackupKeyDerivation.derive("password", byteArrayOf(1), 1, 33)
    }
}
