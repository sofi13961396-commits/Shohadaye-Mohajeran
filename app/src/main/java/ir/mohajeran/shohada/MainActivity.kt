package ir.mohajeran.shohada

import android.os.Bundle
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.text.input.PasswordVisualTransformation
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import coil.compose.AsyncImage
import coil.compose.SubcomposeAsyncImage
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp


/**
 * PBKDF2-HMAC-SHA256 with UTF-8 password encoding, shared with local JVM tests.
 * Returns raw key bytes; callers are responsible for wrapping them as a key.
 */
internal object BackupKeyDerivation {
    fun derive(password: String, salt: ByteArray, iterations: Int, keyBytes: Int): ByteArray {
        require(iterations > 0) { "Iterations must be positive" }
        require(keyBytes > 0) { "Key length must be positive" }
        require(keyBytes <= 32) { "Key length must not exceed SHA-256 output size" }
        require(salt.isNotEmpty()) { "Salt must not be empty" }
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(passwordBytes, "HmacSHA256"))
        var u = mac.doFinal(salt + byteArrayOf(0, 0, 0, 1))
        val derived = u.copyOf()
        try {
            repeat(iterations - 1) {
                u = mac.doFinal(u)
                for (index in derived.indices) {
                    derived[index] = (derived[index].toInt() xor u[index].toInt()).toByte()
                }
            }
            return derived.copyOf(keyBytes)
        } finally {
            passwordBytes.fill(0)
            u.fill(0)
            derived.fill(0)
        }
    }
}

/**
 * Portable, password-encrypted backup for the app's currently persisted local data.
 * Format: 8-byte magic, 16-byte salt, 12-byte GCM nonce, authenticated ciphertext.
 */
private object MemorialBackup {
    private const val MAGIC = "SHOHADA1"
    private const val ITERATIONS = 310_000
    private const val KEY_BITS = 256
    private const val MAX_BACKUP_BYTES = 10 * 1024 * 1024
    private val preferenceFiles = listOf("martyr_favorites", "quran_khatm_local", "memorial_settings", "community_drafts_local")

    fun create(context: android.content.Context, password: String): ByteArray {
        require(password.length >= 10) { "Backup password must contain at least 10 characters" }
        val root = JSONObject().put("format", 1).put("createdAt", System.currentTimeMillis())
        val all = JSONObject()
        preferenceFiles.forEach { fileName ->
            val prefs = context.getSharedPreferences(fileName, android.content.Context.MODE_PRIVATE)
            val values = JSONObject()
            prefs.all.forEach { (key, value) ->
                when (value) {
                    is String -> values.put(key, JSONObject().put("type", "string").put("value", value))
                    is Boolean -> values.put(key, JSONObject().put("type", "boolean").put("value", value))
                    is Int -> values.put(key, JSONObject().put("type", "int").put("value", value))
                    is Long -> values.put(key, JSONObject().put("type", "long").put("value", value))
                    is Float -> values.put(key, JSONObject().put("type", "float").put("value", value.toDouble()))
                    is Set<*> -> values.put(key, JSONObject().put("type", "stringSet").put("value", JSONArray(value.filterIsInstance<String>())))
                }
            }
            all.put(fileName, values)
        }
        root.put("preferences", all)
        val plain = root.toString().toByteArray(Charsets.UTF_8)
        require(plain.size <= MAX_BACKUP_BYTES - 8 - 16 - 12 - 16) { "Backup data is too large" }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(password, salt), GCMParameterSpec(128, nonce))
        cipher.updateAAD(MAGIC.toByteArray(Charsets.US_ASCII))
        val encrypted = try { cipher.doFinal(plain) } finally { plain.fill(0) }
        return ByteArrayOutputStream().apply {
            write(MAGIC.toByteArray(Charsets.US_ASCII)); write(salt); write(nonce); write(encrypted)
        }.toByteArray()
    }

    fun readBackup(context: android.content.Context, uri: Uri): ByteArray {
        val input = context.contentResolver.openInputStream(uri) ?: error("Could not open backup")
        input.use { stream ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                require(output.size() + count <= MAX_BACKUP_BYTES) { "Backup file is too large" }
                output.write(buffer, 0, count)
            }
            return output.toByteArray()
        }
    }

    fun restore(context: android.content.Context, password: String, file: ByteArray) {
        require(file.size <= MAX_BACKUP_BYTES) { "Backup file is too large" }
        val magic = MAGIC.toByteArray(Charsets.US_ASCII)
        require(file.size > magic.size + 16 + 12 + 16) { "Invalid backup" }
        require(file.copyOfRange(0, magic.size).contentEquals(magic)) { "Unknown backup format" }
        val saltStart = magic.size
        val salt = file.copyOfRange(saltStart, saltStart + 16)
        val nonce = file.copyOfRange(saltStart + 16, saltStart + 28)
        val ciphertext = file.copyOfRange(saltStart + 28, file.size)
        // New backups use the same UTF-8 PBKDF2 implementation on every API.
        // Also try the original Android provider derivation for older API-26+ backups.
        val plain = try {
            decryptBackup(password, salt, nonce, ciphertext, magic, legacy = false)
        } catch (currentFailure: Exception) {
            if (android.os.Build.VERSION.SDK_INT < 26) throw currentFailure
            try {
                decryptBackup(password, salt, nonce, ciphertext, magic, legacy = true)
            } catch (_: Exception) {
                throw currentFailure
            }
        }
        val json = JSONObject(String(plain, Charsets.UTF_8))
        require(json.optInt("format") == 1) { "Unsupported backup version" }
        val all = json.getJSONObject("preferences")
        val restored = mutableMapOf<String, Map<String, Any>>()
        preferenceFiles.forEach { fileName ->
            val values = all.optJSONObject(fileName) ?: JSONObject()
            val entries = mutableMapOf<String, Any>()
            values.keys().forEach { key ->
                val item = values.getJSONObject(key)
                when (item.getString("type")) {
                    "string" -> entries[key] = item.getString("value")
                    "boolean" -> entries[key] = item.getBoolean("value")
                    "int" -> entries[key] = item.getInt("value")
                    "long" -> entries[key] = item.getLong("value")
                    "float" -> entries[key] = item.getDouble("value").toFloat()
                    "stringSet" -> {
                        val array = item.getJSONArray("value")
                        entries[key] = (0 until array.length()).map { array.getString(it) }.toSet()
                    }
                    else -> error("Unknown preference type")
                }
            }
            restored[fileName] = entries
        }

        // Snapshot every target first. If any commit fails, try to roll all files back.
        val original: Map<String, Map<String, Any>> = preferenceFiles.associateWith { fileName ->
            context.getSharedPreferences(fileName, android.content.Context.MODE_PRIVATE).all
                .mapNotNull { (key, value) ->
                    if (value == null) null
                    else key to (if (value is Set<*>) value.filterIsInstance<String>().toSet() else value)
                }.toMap()
        }
        try {
            restored.forEach { (fileName, entries) -> writePreferences(context, fileName, entries) }
        } catch (failure: Throwable) {
            var rollbackFailure: Throwable? = null
            original.forEach { (fileName, entries) ->
                try { writePreferences(context, fileName, entries) }
                catch (rollback: Throwable) { if (rollbackFailure == null) rollbackFailure = rollback }
            }
            if (rollbackFailure != null) {
                throw IllegalStateException("Restore failed and rollback was incomplete", failure)
            }
            throw failure
        }
    }

    private fun writePreferences(
        context: android.content.Context,
        fileName: String,
        entries: Map<String, Any>
    ) {
        val editor = context.getSharedPreferences(fileName, android.content.Context.MODE_PRIVATE).edit().clear()
        entries.forEach { (key, value) ->
            when (value) {
                is String -> editor.putString(key, value)
                is Boolean -> editor.putBoolean(key, value)
                is Int -> editor.putInt(key, value)
                is Long -> editor.putLong(key, value)
                is Float -> editor.putFloat(key, value)
                is Set<*> -> editor.putStringSet(key, value.filterIsInstance<String>().toSet())
            }
        }
        check(editor.commit()) { "Could not save restored preferences" }
    }

    private fun decryptBackup(
        password: String,
        salt: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        magic: ByteArray,
        legacy: Boolean
    ): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = if (legacy) deriveLegacyKey(password, salt) else deriveKey(password, salt)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
        cipher.updateAAD(magic)
        return cipher.doFinal(ciphertext)
    }

    private fun deriveLegacyKey(password: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_BITS)
        return try {
            SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded, "AES")
        } finally { spec.clearPassword() }
    }

    private fun deriveKey(password: String, salt: ByteArray): SecretKeySpec =
        SecretKeySpec(BackupKeyDerivation.derive(password, salt, ITERATIONS, KEY_BITS / 8), "AES")
}

private data class Martyr(val id: String, val name: String, val tags: List<String> = emptyList())

internal val martyrNames = listOf(
"سید جواد موسوی","علی‌اکبر زنجانی","حسن صوفی","محمدتقی ترکمنی","محمد الوندی",
"قربانعلی عظیمی","غلامعلی سلیمانی","کمندعلی سلیمانی","حسین براتی","نصرت‌الله حسنی",
"نباتعلی مولایی","جعفر حیدری","بیرامعلی حیدری","محسن خلجی","پرویز الهی",
"احمد رشیدی","احمد میرزایی","غدیر جمشیدی","غلام سلیمانی","قندعلی خلج",
"قاسم عیوضی","علیرضا باقری","حسن سلیمانی","یدالله زارعی","رمضان بهرامی",
"رمضان نجاری","صفر سلطانی","فرضعلی زارعی","فضل‌علی نجاری","رضا سلیمانی",
"رجبعلی صوفی","حیدر احمدی","صفر مغول","رمضان یقینی","علی اسماعیلی",
"صفر شفیعی","علی مولایی","صفدر اسماعیلی","شمس‌الله امینی","شعبان شعبانی",
"اروجعلی آلباد","علی باقری","ماشاالله ملایی","محمد صفری","محمد عظیمی",
"مجید جمعه","عشقعلی ابراهیمی","عشقعلی صادقی","عزت‌الله فرهادی","محمدصادق ترکمنی",
"محمد بختیاری","محمود حیدری","مرتضی بختیاری","مصطفی قنبری","نایب‌علی زارعی",
"مهدی زارعی","مسلم ملایی","مهدی جمعه"
)
private val martyrs = martyrNames.mapIndexed { i, name ->
    val tags = buildList {
        if (name in listOf("حسن صوفی","محمدتقی ترکمنی","محمد الوندی")) add("سردار شاخص")
        if (name in listOf("مصطفی قنبری","غدیر جمشیدی")) add("جاویدالاثر")
        if (name in listOf("علی‌اکبر زنجانی","قربانعلی عظیمی")) add("طلبه شهید")
        if (name in listOf("مهدی جمعه","مجید جمعه","یدالله زارعی","مهدی زارعی","علی اسماعیلی","صفدر اسماعیلی")) add("خانواده دو شهید")
    }
    Martyr("SH-%03d".format(i + 1), name, tags)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MemorialApp() }
    }
}

@Composable
private fun MemorialApp() {
    val pageStack = remember { mutableStateListOf("خانه") }
    val page = pageStack.lastOrNull() ?: "خانه"
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<Martyr?>(null) }
    fun navigateTo(destination: String) { if (destination != page) pageStack.add(destination) }
    fun returnToPreviousPage() { if (pageStack.size > 1) pageStack.removeAt(pageStack.lastIndex) else if (page != "خانه") { pageStack.clear(); pageStack.add("خانه") } }
    fun returnHome() { pageStack.clear(); pageStack.add("خانه"); selected = null; query = "" }
    BackHandler(enabled = selected != null || page != "خانه") { if (selected != null) selected = null else returnToPreviousPage() }
    val uriHandler = LocalUriHandler.current
    val context = LocalContext.current
    val settingsPrefs = remember { context.getSharedPreferences("memorial_settings", android.content.Context.MODE_PRIVATE) }
    var darkMode by remember { mutableStateOf(settingsPrefs.getBoolean("dark_mode_preference", false)) }
    var fontScale by remember { mutableFloatStateOf(settingsPrefs.getFloat("font_scale", 1f)) }
    var persianDigits by remember { mutableStateOf(settingsPrefs.getBoolean("persian_digits", true)) }
    val favoritesPrefs = remember { context.getSharedPreferences("martyr_favorites", android.content.Context.MODE_PRIVATE) }
    var favoriteIds by remember {
        mutableStateOf(favoritesPrefs.getStringSet("ids", emptySet())?.toSet() ?: emptySet())
    }
    fun toggleFavorite(id: String) {
        favoriteIds = if (id in favoriteIds) favoriteIds - id else favoriteIds + id
        favoritesPrefs.edit().putStringSet("ids", favoriteIds.toSet()).apply()
    }
    val navy = if (darkMode) Color(0xFFE5D6B5) else Color(0xFF142638)
    val gold = Color(0xFFC6A45B)
    val cream = if (darkMode) Color(0xFF101820) else Color(0xFFF7F4EC)
    val surface = if (darkMode) Color(0xFF1B2935) else Color.White
    val pages = listOf("خانه", "شهدا", "ختم قرآن", "گالری", "اسناد", "درباره")
    val icons = listOf(Icons.Default.Home, Icons.Default.Groups, Icons.Default.MenuBook, Icons.Default.PhotoLibrary, Icons.Default.Description, Icons.Default.Info)

    val baseDensity = LocalDensity.current
    CompositionLocalProvider(LocalDensity provides androidx.compose.ui.unit.Density(baseDensity.density, baseDensity.fontScale * fontScale)) {
    MaterialTheme(colorScheme = if (darkMode) darkColorScheme(primary = navy, secondary = gold, background = cream, surface = surface) else lightColorScheme(primary = navy, secondary = gold, background = cream, surface = surface)) {
        if (selected != null) {
            Column(Modifier.fillMaxSize().background(cream).verticalScroll(rememberScrollState()).padding(20.dp), horizontalAlignment = Alignment.End) {
                Text("بازگشت به فهرست", color = navy, modifier = Modifier.clickable { selected = null }.padding(8.dp))
                Spacer(Modifier.height(20.dp))
                Text(selected!!.name, fontSize = 27.sp, fontWeight = FontWeight.Bold, color = navy)
                Text(selected!!.id, color = gold)
                archivalPhotoUrl(selected!!.name)?.let { photoUrl ->
                    Spacer(Modifier.height(12.dp))
                    ArchivalPhotoPreview(photoUrl, "تصویر آرشیوی ${selected!!.name}", Modifier.fillMaxWidth().height(230.dp))
                    Text("تصویر از آرشیو محلی؛ وضعیت تطبیق نهایی و اجازه بازنشر نیازمند بررسی است.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, textAlign = TextAlign.End)
                }
                OutlinedButton(onClick = { toggleFavorite(selected!!.id) }, modifier = Modifier.fillMaxWidth()) {
                    Icon(if (selected!!.id in favoriteIds) Icons.Default.Star else Icons.Default.StarBorder, contentDescription = null, tint = gold)
                    Spacer(Modifier.width(8.dp))
                    Text(if (selected!!.id in favoriteIds) "حذف از علاقه‌مندی‌ها" else "افزودن به علاقه‌مندی‌ها")
                }
                selected!!.tags.forEach { Text(it, color = navy, fontSize = 12.sp) }
                if (archivalPhotoUrl(selected!!.name) == null) {
                    MemorialArtworkTile(selected!!.name, Modifier.fillMaxWidth().height(170.dp))
                    Text("طرح هنری یادبود است و عکس واقعی شهید محسوب نمی‌شود؛ تصویر مستند پس از تطبیق با خانواده افزوده خواهد شد.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, textAlign = TextAlign.End)
                }
                SectionCard("معرفی اولیه", martyrShortDescription(selected!!))
                SectionCard(
                    "مبنای ثبت در گنجینه",
                    "نام این شهید در گزارش خبرگزاری تسنیم درباره یادواره ۵۸ شهید شهر مهاجران آمده است. این منبع، حضور نام در فهرست یادواره را پشتیبانی می‌کند؛ اما به‌تنهایی سند تاریخ تولد، محل تولد، تاریخ شهادت، محل دفن یا جزئیات زندگی‌نامه نیست."
                )
                Text(
                    "آرشیو محلی «نقطه وصل | شهدای مهاجران» ↗",
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 11.sp,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://yaransaleh.blogfa.com/category/13")
                    }
                )
                Text(
                    "یادداشت: آرشیوهای قدیمی با عنوان ۵۵ یا ۵۷ شهید، منابع تاریخی و تکمیلی‌اند؛ فهرست فعلی برنامه بر مبنای گزارش یادواره ۵۸ شهید نگهداری می‌شود و اختلاف شمارش‌ها پنهان نشده است.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.sp,
                    lineHeight = 18.sp,
                    textAlign = TextAlign.End
                )
                Text(
                    "مشاهده منبع فهرست ۵۸ شهید ↗",
                    color = Color(0xFF315B78),
                    fontSize = 11.sp,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1397/11/19/1942736/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%AF%D8%B1-%D8%B4%D8%A8-%D8%B4%D9%87%D8%A7%D8%AF%D8%AA-%D8%AD%D8%B6%D8%B1%D8%AA-%D8%B2%D9%87%D8%B1%D8%A7-%D8%B3-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF")
                    }
                )
                when (selected!!.name) {
                    "مهدی جمعه" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مجید جمعه ثبت شده است.")
                    "مجید جمعه" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مهدی جمعه ثبت شده است.")
                    "یدالله زارعی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مهدی زارعی ثبت شده است.")
                    "مهدی زارعی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با یدالله زارعی ثبت شده است.")
                    "علی اسماعیلی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با صفدر اسماعیلی ثبت شده است.")
                    "صفدر اسماعیلی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با علی اسماعیلی ثبت شده است.")
                }
                if ("جاویدالاثر" in selected!!.tags) {
                    SectionCard(
                        "یادداشت وضعیت پرونده",
                        "این نام در گزارش یادواره در دسته جاویدالاثرها آمده است. این برچسب بازتاب دسته‌بندی همان گزارش است و به‌تنهایی وضعیت نهایی مفقودی، بازگشت پیکر یا جزئیات پرونده را مشخص نمی‌کند؛ برای به‌روزرسانی باید سند رسمی یا تأیید خانواده بررسی شود."
                    )
                }
                if ("طلبه شهید" in selected!!.tags) {
                    SectionCard(
                        "یادداشت پژوهشی",
                        "گزارش یادواره این شهید را در گروه شهدای طلبه معرفی کرده است. مشخصات تحصیلی، محل تحصیل و سوابق حوزوی تا دریافت مدرک مستقل در این پرونده قطعی تلقی نمی‌شود."
                    )
                }
                SectionCard(
                    "چک‌لیست تکمیل این پرونده",
                    "✓ نام در فهرست اولیه یادواره ثبت شده است.\n• زندگی‌نامه و مشخصات فردی: نیازمند منبع مستقل\n• عکس اختصاصی و احراز هویت: دریافت نشده\n• وصیت‌نامه و دست‌نوشته: نیازمند سند و اجازه انتشار\n• خاطرات خانواده و همرزمان: نیازمند راستی‌آزمایی و رضایت\n• نوع پیوند با مهاجران: نیازمند تأیید جزئیات محلی"
                )
                SectionCard(
                    "چه مدارکی به تکمیل پرونده کمک می‌کند؟",
                    "تصویر خوانا از سند یا مدرک، نام و نسبت ارائه‌دهنده با شهید، تاریخ و محل ثبت روایت، مشخصات عکاس یا صاحب اثر و اجازه روشن برای نگهداری و انتشار. اصل اسناد نزد خانواده محفوظ بماند؛ اطلاعات تماس و نشانی خصوصی در محتوای عمومی درج نمی‌شود."
                )
                Spacer(Modifier.height(18.dp))
                Text("پرونده شهید", fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                SectionCard("وضعیت مستندات", "این پرونده در نسخه فعلی اولیه است؛ اطلاعاتی که منبع و تطبیق کافی نداشته باشند قطعی نمایش داده نمی‌شوند.")
                if (selected!!.name == "حسن صوفی") {
                    SectionCard(
                        "زندگی‌نامه مستند اولیه",
                        "بر پایه گزارش زندگی‌نامه منتشرشده در خبرگزاری تسنیم، حسن صوفی در سال ۱۳۴۱ در همدان متولد شد. در سال ۱۳۶۰ به سپاه پاسداران همدان پیوست و پس از گذراندن آموزش در کرمانشاه، مسئولیت‌هایی در پادگان شهدای کرمانشاه، تیپ ویژه شهدا و سپاه همدان بر عهده گرفت. سپس به فرماندهی بسیج سپاه همدان منصوب شد."
                    )
                    SectionCard(
                        "سوابق و حضور در جبهه",
                        "همان گزارش، حضور او را در رویدادها و مناطق مرتبط با دربندیخان، عاشورا، والفجر ۲، والفجر ۵، میمک و بدر ذکر می‌کند. این اطلاعات در این پرونده به‌عنوان روایت منتشرشده ثبت شده و برای تکمیل نهایی باید با اسناد محلی و مدارک خانواده تطبیق داده شود."
                    )
                    SectionCard(
                        "تاریخ شهادت",
                        "گزارش تسنیم، شهادت او را در ۲۶ اسفند ۱۳۶۳ و در جریان عملیات بدر ثبت کرده است. تاریخ و جزئیات نهایی پرونده نیازمند تطبیق با سند بنیاد شهید یا سند معتبر محلی است."
                    )
                    SectionCard(
                        "بازگشت پیکر و محل خاک‌سپاری",
                        "در گفت‌وگوی منتشرشده تسنیم با برادر شهید، از مفقودالاثر بودن او پس از عملیات بدر و بازگشت بخش‌هایی از پیکر در مرداد ۱۳۷۸ پس از حدود ۱۵ سال یاد شده است. همان گزارش از خاک‌سپاری در همدان سخن می‌گوید. این جزئیات به‌عنوان روایت خانوادگی منتشرشده ثبت شده و برای پرونده نهایی باید با اسناد بنیاد شهید و خانواده مقابله شود."
                    )
                    Text(
                        "منبع تکمیلی: خبرگزاری تسنیم، گفت‌وگو با برادر شهید درباره بازگشت پیکر ↗",
                        color = Color(0xFF315B78), fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable {
                            uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1392/12/25/314449/%D9%86%D8%A7%DA%AF%D9%81%D8%AA%D9%87-%D9%87%D8%A7%DB%8C%DB%8C-%D8%A7%D8%B2-%D8%AA%D9%85%D8%B1%DB%8C%D9%86-%D8%B4%D8%A8%D8%A7%D9%86%D9%87-%D8%B4%D9%87%DB%8C%D8%AF-%D8%B5%D9%88%D9%81%DB%8C-%D8%A8%D8%B1%D8%A7%DB%8C-%D8%BA%D8%A7%D9%81%D9%84%DA%AF%DB%8C%D8%B1%DB%8C-%D8%AA%D8%A7%D9%86%DA%A9-%D9%87%D8%A7%DB%8C-%D8%B9%D8%B1%D8%A7%D9%82%DB%8C")
                        }
                    )
                    SectionCard(
                        "وضعیت ارتباط با مهاجران",
                        "نام حسن صوفی در فهرست ۵۸ شهید مهاجران که در گزارش یادواره تسنیم منتشر شده آمده است؛ اما زندگی‌نامه یادشده محل تولد او را همدان نوشته است. بنابراین نوع پیوند دقیق او با مهاجران (مانند سکونت خانوادگی یا تعلق محلی) هنوز باید با منبع محلی روشن شود."
                    )
                    Text(
                        "منبع زندگی‌نامه: خبرگزاری تسنیم، «شهید صوفی مقبول اکثریت و الگوی رزمندگان بود» ↗",
                        color = Color(0xFF315B78), fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable {
                            uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1392/12/23/313173/%D8%B4%D9%87%DB%8C%D8%AF-%D8%B5%D9%88%D9%81%DB%8C-%D9%85%D9%82%D8%A8%D9%88%D9%84-%D8%A7%DA%A9%D8%AB%D8%B1%DB%8C%D8%AA-%D9%88-%D8%A7%D9%84%DA%AF%D9%88%DB%8C-%D8%B1%D8%B2%D9%85%D9%86%D8%AF%DA%AF%D8%A7%D9%86-%D8%A8%D9%88%D8%AF")
                        }
                    )
                } else if (selected!!.name == "محمدتقی ترکمنی" || selected!!.name == "محمد الوندی") {
                    SectionCard(
                        "اطلاعات تأییدشده در منبع محلی",
                        "گزارش خبرگزاری تسنیم درباره یادواره شهدای مهاجران، نام این شهید را در میان سه سردار شاخص شهر مهاجران ذکر می‌کند. این گزارش برای اثبات جایگاه او در یادمان محلی قابل استفاده است، اما زندگی‌نامه، تاریخ تولد، سوابق خدمتی و جزئیات شهادت را بیان نمی‌کند؛ بنابراین این موارد تا دریافت سند مستقل، تکمیل‌نشده باقی می‌مانند."
                    )
                    if (selected!!.name == "محمدتقی ترکمنی") {
                        SectionCard(
                            "هشدار تشابه نام؛ دو پرونده مستقل",
                            "شهید محمدتقی ترکمنیِ ثبت‌شده در فهرست شهدای مهاجران، با محمدتقی ترکمانیِ مسئول روابط عمومی و تبلیغات سپاه همدان یک نفر فرض نمی‌شود. زندگی‌نامه‌ای که برای محمدتقی ترکمانی با تاریخ تولد ۲۷ تیر ۱۳۳۹ و شهادت در قراویز در ۱۱ شهریور ۱۳۶۰ منتشر شده، تا زمان دریافت مدرک هویتی یا تأیید خانواده، به این پرونده تعلق ندارد. همچنین محمدصادق ترکمنی نام جداگانه دیگری در فهرست ۵۸ نفره است."
                        )
                    }
                    SectionCard(
                        "وضعیت پژوهش",
                        "برای جلوگیری از اشتباه هم‌نام‌ها، اطلاعات اشخاصی با نام مشابه وارد این پرونده نشده است. تکمیل زندگی‌نامه نیازمند سند بنیاد شهید، اسناد یگان یا روایت مستند خانواده و همرزمان است."
                    )
                    Text(
                        "منبع: خبرگزاری تسنیم، گزارش یادواره ۵۸ شهید و معرفی سه سردار شاخص مهاجران ↗",
                        color = Color(0xFF315B78), fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable {
                            uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1396/12/07/1667376/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D9%88-3-%D8%B3%D8%B1%D8%AF%D8%A7%D8%B1-%D8%B1%D8%B4%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF")
                        }
                    )
                } else if (selected!!.name == "علی‌اکبر زنجانی") {
                    SectionCard(
                        "زندگی‌نامه؛ دو روایت نیازمند تطبیق",
                        "آرشیو محلی «نقطه وصل» او را زاده مهاجران معرفی می‌کند و تاریخ تولد ۲ بهمن ۱۳۴۳ و شهادت ۲۸ بهمن ۱۳۶۳ در بوکان را می‌نویسد. منبع دیگری درباره شهدای روحانی همدان، نام پدر را عبدالله، تولد را ۱۰ آبان ۱۳۴۴ در مهاجران و شهادت را ۱۷ بهمن ۱۳۶۳ در بوکان ثبت کرده است. چون تاریخ‌ها با یکدیگر اختلاف دارند، هیچ‌یک در این نسخه به‌عنوان تاریخ قطعی انتخاب نشده‌اند."
                    )
                    SectionCard(
                        "اطلاعات مشترک دو منبع",
                        "هر دو منبع او را روحانی شهید مرتبط با مهاجران و محل شهادت را بوکان معرفی می‌کنند. برای تعیین تاریخ صحیح تولد و شهادت، پرونده بنیاد شهید یا سند خانواده لازم است."
                    )
                    Text(
                        "منبع محلی: نقطه وصل، پرونده شهید علی‌اکبر زنجانی ↗",
                        color = MaterialTheme.colorScheme.primary, fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable { uriHandler.openUri("https://yaransaleh.blogfa.com/category/13") }
                    )
                    Text(
                        "منبع تکمیلی: حدیث بهشتیان، شهدای روحانی همدان ↗",
                        color = MaterialTheme.colorScheme.primary, fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable { uriHandler.openUri("https://hadisbeheshtian.blogfa.com/?p=6") }
                    )
                } else if (selected!!.name == "قاسم عیوضی") {
                    SectionCard(
                        "روایت تصویری از عملیات کربلای ۵",
                        "گزارش تصویری خبرگزاری تسنیم، عکسی از قاسم عیوضی در منطقه عمومی خرمشهر (شلمچه) در دی‌ماه ۱۳۶۵ را معرفی می‌کند. طبق شرح همان عکس، او جعفر لشکریِ مجروح را بر دوش به اورژانس رساند و هنگام بازگشت بر اثر اصابت ترکش به شهادت رسید. عکاس تصویر محمود بدرفر معرفی شده است."
                    )
                    SectionCard(
                        "محدوده اطلاعات موجود",
                        "این روایت، شرح یک رویداد و شناسایی عکس است؛ تاریخ دقیق شهادت، یگان، محل دفن و دیگر جزئیات زندگی‌نامه در همین منبع ذکر نشده و تا دریافت سند مستقل به آن افزوده نمی‌شود."
                    )
                    Text(
                        "منبع و تصویر: خبرگزاری تسنیم، روایت تصاویر دفاع مقدس، ۳ مهر ۱۳۹۲ ↗",
                        color = MaterialTheme.colorScheme.primary, fontSize = 11.sp,
                        modifier = Modifier.fillMaxWidth().clickable { uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1392/07/03/148089/") }
                    )
                } else {
                    SectionCard("زندگی‌نامه", "شرح زندگی و سوابق پس از بررسی منابع معتبر تکمیل می‌شود.")
                }
                SectionCard("وصیت‌نامه و خاطرات", "اسناد و روایت‌ها پس از تطبیق با صاحب اثر و منبع افزوده می‌شوند.")
                Text(
                    "مسیر پژوهش: در آذر ۱۴۰۴ از انتشار دفتر هشتم مجموعه «وصیت‌نامه کامل شهدای استان همدان» خبر داده شد. باید نام هر شهید مهاجران در متن دفتر بررسی و با اسناد خانواده تطبیق شود؛ صرف انتشار مجموعه، اثبات وجود وصیت‌نامه هر فرد نیست. گزارش رونمایی ↗",
                    color = Color(0xFF315B78), fontSize = 11.sp, textAlign = TextAlign.End,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://seraj24.ir/news-details/253849/%D9%88%DB%8C%DA%98%DA%AF%DB%8C%E2%80%8C%D9%87%D8%A7%DB%8C-%D9%81%D8%B1%D9%85%D8%A7%D9%86%D8%AF%D9%87-%D8%AC%D8%AF%DB%8C%D8%AF-%D9%87%D9%88%D8%A7%D9%81%D8%B6%D8%A7%DB%8C-%D8%B3%D9%BE%D8%A7%D9%87-%D8%A8%D9%87-%D8%B1%D9%88%D8%A7%DB%8C%D8%AA-%D9%87%D9%85%D8%B1%D8%B2%D9%85-%D9%82%D8%AF%DB%8C%D9%85%DB%8C/")
                    }
                )
                Text(
                    "پیشینه تدوین استانی: بنیاد شهید همدان در سال ۱۳۹۵ از گردآوری وصیت‌نامه‌ها در ۲۱ جلد خبر داده بود. گزارش اولیه ↗",
                    color = Color(0xFF6C6C6C), fontSize = 10.sp, textAlign = TextAlign.End,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1395/03/30/1109086/%D9%88%D8%B5%DB%8C%D8%AA-%D9%86%D8%A7%D9%85%D9%87-%D8%B4%D9%87%D8%AF%D8%A7%DB%8C-%D8%A7%D8%B3%D8%AA%D8%A7%D9%86-%D9%87%D9%85%D8%AF%D8%A7%D9%86-%D8%AF%D8%B1-21-%D8%AC%D9%84%D8%AF-%D8%AA%D8%AF%D9%88%DB%8C%D9%86-%D8%B4%D8%AF")
                    }
                )
                SectionCard("تصاویر", "فقط تصاویر تأییدشده مربوط به مهاجران در این بخش قرار می‌گیرند.")
                Spacer(Modifier.height(10.dp))
                Text("وضعیت پرونده: در حال تکمیل مستندات", color = Color(0xFF8A6428))
            }
        } else {
            Scaffold(
                containerColor = cream,
                bottomBar = {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                        pages.forEachIndexed { index, label ->
                            NavigationBarItem(
                                selected = page == label,
                                onClick = { pageStack.clear(); pageStack.add(label); query = ""; selected = null },
                                icon = { Icon(icons[index], contentDescription = label, modifier = Modifier.size(24.dp)) },
                                label = { Text(label, fontSize = 11.sp, maxLines = 1) }
                            )
                        }
                    }
                }
            ) { padding ->
                Column(Modifier.fillMaxSize().padding(padding)) {
                    Header(navy, gold, page != "خانه", onBack = { returnToPreviousPage() }, onHome = { returnHome() })
                    Box(Modifier.weight(1f).fillMaxWidth()) {
                    when (page) {
                        "خانه" -> HomePage(navy, gold, cream, onNavigate = { navigateTo(it) })
                        "شهدا" -> MartyrsPage(navy, query, favoriteIds, persianDigits, onQuery = { query = it }, onSelect = { selected = it }, onToggleFavorite = { toggleFavorite(it) })
                        "ختم قرآن" -> QuranKhatmPage(navy, gold, persianDigits)
                        "آیه و حدیث روز" -> DailyWisdomPage(navy, gold)
                        "تقویم" -> OccasionsCalendarPage(navy, gold)
                        "تنظیمات" -> SettingsPage(navy, gold, darkMode, { value -> darkMode = value; settingsPrefs.edit().putBoolean("dark_mode_preference", value).apply() }, fontScale, { value -> fontScale = value; settingsPrefs.edit().putFloat("font_scale", value).apply() }, persianDigits, { value -> persianDigits = value; settingsPrefs.edit().putBoolean("persian_digits", value).apply() })
                        "تاریخچه دفاع مقدس" -> WarHistoryPage(navy, gold)
                        "گالری" -> GalleryPage(navy, gold) { navigateTo("افزودن عکس برای بررسی") }
                        "افزودن عکس برای بررسی" -> LocalEvidenceQueuePage(title = "ارسال عکس برای بررسی", description = "عکس‌ها فقط در صف محلی این گوشی ثبت می‌شوند. تا زمان احراز ارتباط با مهاجران، منبع و اجازه انتشار، در گالری عمومی نمایش داده نمی‌شوند.", preferenceName = "gallery_local_queue", mimeTypes = arrayOf("image/*"), navy = navy, gold = gold, emptyText = "هنوز عکسی برای بررسی انتخاب نشده است.")
                        "اسناد" -> DocumentsPage(navy, gold)
                        "خاطرات و روایت‌ها" -> CollectionHubPage("خاطرات و روایت‌ها", "روایت‌های خانواده‌ها، همرزمان و اهالی مهاجران؛ هر روایت با نام راوی، زمان ثبت و وضعیت بررسی.", listOf("خاطرات خانواده‌ها" to "روایت‌های دریافتی پس از ثبت منبع و رضایت راوی منتشر می‌شوند.", "خاطرات همرزمان" to "نام یگان، دوره حضور و ارتباط روایت با شهید باید تا حد امکان مشخص باشد.", "تاریخ شفاهی مهاجران" to "مصاحبه‌های صوتی و تصویری پس از پیاده‌سازی، بررسی و اجازه انتشار افزوده می‌شوند."), navy, gold)
                        "خانواده‌های دو شهید" -> CollectionHubPage("خانواده‌های دو شهید", "سه پیوند خانوادگی در گزارش یادواره شهدای مهاجران معرفی شده‌اند.", listOf("خانواده جمعه" to "مهدی جمعه و مجید جمعه؛ پیوند ثبت‌شده در گزارش یادواره.", "خانواده زارعی" to "یدالله زارعی و مهدی زارعی؛ پیوند ثبت‌شده در گزارش یادواره.", "خانواده اسماعیلی" to "علی اسماعیلی و صفدر اسماعیلی؛ پیوند ثبت‌شده در گزارش یادواره."), navy, gold)
                        "مناطق عملیاتی" -> CollectionHubPage("مناطق عملیاتی", "این بخش به‌تدریج با تطبیق پرونده شهدا و منابع تاریخی تکمیل می‌شود.", listOf("مناطق ذکرشده در منابع" to "نام منطقه فقط زمانی به پرونده شهید پیوند می‌خورد که منبع معتبر آن را تأیید کند.", "نقشه جغرافیایی" to "نقشه تعاملی پس از گردآوری و بازبینی داده‌های مکانی افزوده می‌شود.", "گاه‌شمار عملیات‌ها" to "گاه‌شمار موجود در بخش تاریخچه دفاع مقدس قابل مشاهده است."), navy, gold)
                        "شهدای گمنام" -> CollectionHubPage("شهدای گمنام مدفون در مهاجران", "گزارش یادواره از وجود دو شهید گمنام مدفون در مهاجران خبر می‌دهد. این بخش جدا از فهرست ۵۸ شهید نام‌دار نگهداری می‌شود.", listOf("اطلاعات یادمان" to "تعداد اعلام‌شده در گزارش محلی: دو شهید گمنام.", "مشخصات و تصاویر" to "هرگونه مشخصات، تصویر یا جزئیات تدفین فقط پس از تأیید مسئولان یادمان و سند معتبر افزوده می‌شود."), navy, gold)
                        "کتابخانه و منابع" -> ResearchLibraryPage(navy, gold)
                        "مشارکت مردمی" -> CommunityDraftPage(navy, gold)
                        "راهنما و حریم خصوصی" -> HelpPrivacyPage(navy, gold)
                        "یادمان‌ها و مکان‌ها" -> PlacesMemorialsPage(navy, gold)
                        else -> AboutPage(navy, gold)
                    }
                    }
                }
            }
        }
    }
    }
}

@Composable
private fun SettingsPage(navy: Color, gold: Color, darkMode: Boolean, onDarkModeChange: (Boolean) -> Unit, fontScale: Float, onFontScaleChange: (Float) -> Unit, persianDigits: Boolean, onPersianDigitsChange: (Boolean) -> Unit) {
    val context = LocalContext.current
    var backupPassword by remember { mutableStateOf("") }
    var backupDialog by remember { mutableStateOf("") }
    var backupMessage by remember { mutableStateOf("") }
    var pendingBackup by remember { mutableStateOf<ByteArray?>(null) }
    var selectedBackupUri by remember { mutableStateOf<Uri?>(null) }
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val payload = pendingBackup
        if (payload != null) {
            try {
                if (uri != null) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { it.write(payload) } ?: error("امکان نوشتن فایل فراهم نشد")
                    }.onSuccess { backupMessage = "پشتیبان رمزگذاری‌شده ذخیره شد." }
                        .onFailure { backupMessage = "ذخیره پشتیبان ناموفق بود: ${it.message}" }
                }
            } finally {
                payload.fill(0)
                pendingBackup = null
            }
        } else {
            pendingBackup = null
        }
    }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        selectedBackupUri = uri
        if (uri != null) { backupPassword = ""; backupDialog = "import" }
    }
    val prefs = remember { context.getSharedPreferences("memorial_settings", android.content.Context.MODE_PRIVATE) }
    var occasionAlerts by remember { mutableStateOf(prefs.getBoolean("occasion_alerts", true)) }
    var anniversaryAlerts by remember { mutableStateOf(prefs.getBoolean("anniversary_alerts", true)) }
    var contentAlerts by remember { mutableStateOf(prefs.getBoolean("content_alerts", false)) }
    var mobileDataAllowed by remember { mutableStateOf(prefs.getBoolean("mobile_data_downloads", false)) }
    var anonymousDefault by remember { mutableStateOf(prefs.getBoolean("anonymous_default", false)) }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("تنظیمات برنامه", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("انتخاب‌های این صفحه فعلاً روی همین دستگاه ذخیره می‌شوند.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        Spacer(Modifier.height(14.dp))
        SettingsGroup("ظاهر و نمایش", navy) {
            SettingsSwitch("حالت شب", "تغییر پوسته در همه بخش‌های اصلی برنامه.", darkMode, onDarkModeChange)
            SettingsSwitch("استفاده از ارقام فارسی", "نمایش شمارنده‌ها و آمار با رقم‌های فارسی در بخش‌های پشتیبانی‌شده.", persianDigits, onPersianDigitsChange)
            Text("اندازه نوشته: ${(fontScale * 100).toInt()}٪", color = navy, fontWeight = FontWeight.SemiBold)
            Slider(value = fontScale, onValueChange = onFontScaleChange, valueRange = 0.85f..1.25f)
            Text("اندازه قلم روی متن‌های برنامه اعمال می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
            OutlinedButton(onClick = {
                onDarkModeChange(false)
                onFontScaleChange(1f)
                onPersianDigitsChange(true)
            }, modifier = Modifier.fillMaxWidth()) { Text("بازگردانی تنظیمات ظاهری به حالت پیش‌فرض") }
        }
        SettingsGroup("اعلان‌ها", navy) {
            SettingsSwitch("مناسبت‌های مذهبی و ملی", "ترجیح دریافت یادآوری مناسبت‌ها.", occasionAlerts) {
                occasionAlerts = it; prefs.edit().putBoolean("occasion_alerts", it).apply()
            }
            SettingsSwitch("سالگرد شهدا", "ترجیح یادآوری سالگردهای تأییدشده.", anniversaryAlerts) {
                anniversaryAlerts = it; prefs.edit().putBoolean("anniversary_alerts", it).apply()
            }
            SettingsSwitch("محتوای تازه برنامه", "ترجیح اطلاع از انتشار محتوای جدید.", contentAlerts) {
                contentAlerts = it; prefs.edit().putBoolean("content_alerts", it).apply()
            }
            Text("توجه: این گزینه‌ها ترجیحات شما را ذخیره می‌کنند؛ سامانه زمان‌بندی و ارسال اعلان هنوز متصل نشده است.", color = Color(0xFF8A6428), fontSize = 11.sp)
        }
        SettingsGroup("ذخیره‌سازی و مشارکت", navy) {
            SettingsSwitch("اجازه دانلود با اینترنت موبایل", "خاموش: فقط Wi-Fi مجاز است. روشن: دانلود با اینترنت سیم‌کارت هم مجاز می‌شود.", mobileDataAllowed) {
                mobileDataAllowed = it; prefs.edit().putBoolean("mobile_data_downloads", it).apply()
            }
            SettingsSwitch("ناشناس بودن به‌صورت پیش‌فرض", "برای فرم‌های مشارکت آینده؛ هر ارسال همچنان نیازمند رضایت و بررسی است.", anonymousDefault) {
                anonymousDefault = it; prefs.edit().putBoolean("anonymous_default", it).apply()
            }
        }
        SettingsGroup("پشتیبان‌گیری و بازیابی", navy) {
            Text("از علاقه‌مندی شهدا، گزارش صفحات ختم قرآن و تنظیمات محلی، یک فایل رمزگذاری‌شده می‌سازد. برای بازیابی روی گوشی دیگر، همین فایل و رمز انتخابی لازم است.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 20.sp)
            OutlinedButton(onClick = { backupPassword = ""; backupDialog = "export" }, modifier = Modifier.fillMaxWidth()) { Text("ساخت پشتیبان رمزگذاری‌شده") }
            OutlinedButton(onClick = { importLauncher.launch(arrayOf("application/octet-stream", "application/*", "*/*")) }, modifier = Modifier.fillMaxWidth()) { Text("بازیابی از فایل پشتیبان") }
            if (backupMessage.isNotBlank()) Text(backupMessage, color = navy, fontSize = 11.sp)
        }
        SettingsGroup("حریم خصوصی", navy) {
            Text("فایل پشتیبان با رمز انتخابی شما رمزگذاری می‌شود. رمز را جداگانه و امن نگه دارید؛ بدون آن بازیابی ممکن نیست. همگام‌سازی ابری و حساب کاربری هنوز راه‌اندازی نشده‌اند.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 21.sp)
        }
        if (backupDialog == "export" || backupDialog == "import") {
            val importing = backupDialog == "import"
            AlertDialog(
                onDismissRequest = { backupDialog = "" },
                title = { Text(if (importing) "بازیابی پشتیبان" else "رمزگذاری فایل پشتیبان") },
                text = {
                    Column {
                        Text(if (importing) "رمز فایل را وارد کنید. داده‌های محلی فعلی با داده‌های فایل جایگزین می‌شوند." else "یک رمز قوی با حداقل ۱۰ نویسه انتخاب کنید و آن را برای بازیابی نگه دارید.")
                        OutlinedTextField(value = backupPassword, onValueChange = { backupPassword = it }, label = { Text("رمز پشتیبان") }, singleLine = true, visualTransformation = PasswordVisualTransformation())
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        if (backupPassword.length < 10) {
                            backupMessage = "رمز باید حداقل ۱۰ نویسه داشته باشد."
                        } else if (importing) {
                            val uri = selectedBackupUri
                            if (uri != null) {
                                runCatching {
                                    val bytes = MemorialBackup.readBackup(context, uri)
                                    MemorialBackup.restore(context, backupPassword, bytes)
                                }.onSuccess { backupMessage = "بازیابی انجام شد. برای مشاهده همه تغییرات، برنامه را یک‌بار ببندید و دوباره باز کنید." }
                                    .onFailure { backupMessage = "بازیابی ناموفق بود؛ رمز یا فایل را بررسی کنید." }
                            }
                            backupDialog = ""
                        } else {
                            runCatching { MemorialBackup.create(context, backupPassword) }
                                .onSuccess { pendingBackup = it; backupDialog = ""; exportLauncher.launch("Shohadaye-Mohajeran-Backup.shb") }
                                .onFailure { backupMessage = "ساخت پشتیبان ناموفق بود: ${it.message}"; backupDialog = "" }
                        }
                    }) { Text(if (importing) "بازیابی" else "ساخت فایل") }
                },
                dismissButton = { TextButton(onClick = { backupDialog = "" }) { Text("انصراف") } }
            )
        }
        Spacer(Modifier.height(10.dp))
        Text("نسخه اولیه تنظیمات — برخی گزینه‌ها تا اتصال قابلیت مربوطه فقط به‌عنوان ترجیح ذخیره می‌شوند.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
    }
}

@Composable
private fun SettingsGroup(title: String, navy: Color, content: @Composable ColumnScope.() -> Unit) {
    Card(Modifier.fillMaxWidth().padding(vertical = 6.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), shape = RoundedCornerShape(16.dp)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
            Text(title, color = navy, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun SettingsSwitch(title: String, subtitle: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
        Switch(checked = checked, onCheckedChange = onCheckedChange)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 16.sp)
        }
    }
}

@Composable
private fun Header(navy: Color, gold: Color, showNavigation: Boolean, onBack: () -> Unit, onHome: () -> Unit) {
    Column(Modifier.fillMaxWidth().background(Color(0xFF142638)).padding(horizontal = 16.dp, vertical = 13.dp), horizontalAlignment = Alignment.End) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                Text("یادمان و آرشیو دیجیتال", color = gold, fontSize = 11.sp)
                Text("شهدای مهاجران", color = Color.White, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            }
            if (showNavigation) {
                IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, contentDescription = "بازگشت به صفحه قبل", tint = gold, modifier = Modifier.size(23.dp)) }
                IconButton(onClick = onHome) { Icon(Icons.Default.Home, contentDescription = "بازگشت به خانه", tint = Color.White, modifier = Modifier.size(23.dp)) }
            }
        }
        Text("همدان | گنجینه‌ای برای نسل‌های آینده", color = Color(0xFFE5DFD2), fontSize = 11.sp)
    }
}

@Composable
private fun HomeLeadersStrip() {
    val uriHandler = LocalUriHandler.current
    val portraits = listOf(
        Triple("امام خمینی", "https://commons.wikimedia.org/wiki/Special:Redirect/file/Khomeini_portrait.jpg", "https://commons.wikimedia.org/wiki/File:Khomeini_portrait.jpg"),
        Triple("آیت‌الله خامنه‌ای", "https://commons.wikimedia.org/wiki/Special:Redirect/file/Portrait_of_Ali_Khamenei.jpg", "https://commons.wikimedia.org/wiki/File:Portrait_of_Ali_Khamenei.jpg"),
        Triple("آیت‌الله مجتبی خامنه‌ای", "https://commons.wikimedia.org/wiki/Special:Redirect/file/Portrait_of_Mojtaba_Khamenei_%282%29.jpg", "https://commons.wikimedia.org/wiki/File:Portrait_of_Mojtaba_Khamenei_%282%29.jpg")
    )
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.End) {
        Text("یادبود چهره‌های انقلاب", color = MaterialTheme.colorScheme.onSurface, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(7.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(9.dp)) {
            portraits.forEach { (name, imageUrl, sourceUrl) ->
                Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                    SubcomposeAsyncImage(
                        model = imageUrl,
                        contentDescription = name,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.size(width = 76.dp, height = 88.dp).clip(RoundedCornerShape(13.dp)).clickable { uriHandler.openUri(sourceUrl) },
                        loading = {
                            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceVariant), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator(color = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            }
                        },
                        error = {
                            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceVariant), contentAlignment = Alignment.Center) {
                                Icon(Icons.Default.Person, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(34.dp))
                            }
                        }
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(name, color = MaterialTheme.colorScheme.onSurface, fontSize = 9.sp, textAlign = TextAlign.Center, maxLines = 2, lineHeight = 13.sp)
                }
            }
        }
        Text("برای مشاهده منبع و مجوز هر عکس، روی تصویر بزنید. انتساب: Wikimedia Commons / Khamenei.ir", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 8.sp, textAlign = TextAlign.End)
    }
}

@Composable
private fun HomeMemorialArtwork() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF142638)),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Box(
            Modifier.fillMaxWidth().height(158.dp).background(
                Brush.horizontalGradient(listOf(Color(0xFF10283B), Color(0xFF29485A), Color(0xFF9A7540)))
            )
        ) {
            Icon(Icons.Default.Forest, contentDescription = null, tint = Color.White.copy(alpha = .14f), modifier = Modifier.align(Alignment.BottomStart).size(130.dp))
            Icon(Icons.Default.LocalFlorist, contentDescription = null, tint = Color(0xFFE6C47A).copy(alpha = .30f), modifier = Modifier.align(Alignment.BottomEnd).size(92.dp))
            Icon(Icons.Default.MilitaryTech, contentDescription = null, tint = Color(0xFFFFE2A0), modifier = Modifier.align(Alignment.CenterStart).padding(start = 24.dp).size(54.dp))
            Column(Modifier.align(Alignment.CenterEnd).padding(horizontal = 18.dp), horizontalAlignment = Alignment.End) {
                Text("یادشان چراغ راه ماست", color = Color(0xFFFFD98A), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("گنجینه تصویری شهدای مهاجران", color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.ExtraBold)
                Text("نام‌ها، روایت‌ها و خاطرات یک شهر", color = Color.White.copy(alpha = .85f), fontSize = 10.sp)
            }
        }
    }
}

@Composable
private fun HomePage(navy: Color, gold: Color, cream: Color, onNavigate: (String) -> Unit) {
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { HomeLeadersStrip() }
        item { HomeMemorialArtwork() }
        item { TodayApprovedOccasionBanner(navy, gold) { onNavigate("تقویم") } }
        item { HomeDailyVerseCard(navy, gold) { onNavigate("آیه و حدیث روز") } }
        item {
            Column(Modifier.fillMaxWidth().background(Color(0xFF142638), RoundedCornerShape(18.dp)).padding(18.dp), horizontalAlignment = Alignment.End) {
                Text("به یاد ۵۸ شهید مهاجران", color = gold, fontSize = 13.sp)
                Text("روایت زندگی، ایثار و خاطره", color = Color.White, fontSize = 21.sp, fontWeight = FontWeight.Bold)
                Text("یک آرشیو محلی، مستند و ماندگار برای نسل‌های آینده", color = Color.White.copy(alpha = .8f), fontSize = 12.sp)
                Spacer(Modifier.height(12.dp))
                Button(onClick = { onNavigate("شهدا") }, colors = ButtonDefaults.buttonColors(containerColor = gold)) {
                    Text("مشاهده فهرست شهدا", color = Color(0xFF142638))
                }
            }
        }
        item { Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatCard("۵۸", "شهید", Modifier.weight(1f), navy)
            StatCard("۲", "جاویدالاثر", Modifier.weight(1f), navy)
            StatCard("۳", "سردار شاخص", Modifier.weight(1f), navy)
        } }
        item { Text("بخش‌های یادمان", color = navy, fontSize = 19.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End) }
        item { MenuCard("فهرست شهدا", "جست‌وجو و مشاهده پرونده ۵۸ شهید", Icons.Default.Groups, navy) { onNavigate("شهدا") } }
        item { MenuCard("ختم قرآن به نیابت از شهدا", "مشارکت در قرائت و ثبت صفحات خوانده‌شده", Icons.Default.MenuBook, navy) { onNavigate("ختم قرآن") } }
        item { MenuCard("آیه و حدیث روز", "هر روز یک آیه و یک حدیث با ترجمه و منبع", Icons.Default.AutoStories, navy) { onNavigate("آیه و حدیث روز") } }
        item { MenuCard("تقویم و مناسبت‌ها", "تقویم شمسی و مناسبت‌های مذهبی و یادبودها", Icons.Default.CalendarMonth, navy) { onNavigate("تقویم") } }
        item { MenuCard("تاریخچه دفاع مقدس", "دانشنامه جنگ هشت‌ساله، عملیات‌ها و جبهه‌ها", Icons.Default.History, navy) { onNavigate("تاریخچه دفاع مقدس") } }
        item { MenuCard("گالری تصاویر", "عکس‌های تأییدشده مختص مهاجران", Icons.Default.PhotoLibrary, navy) { onNavigate("گالری") } }
        item { MenuCard("وصیت‌نامه و اسناد", "دست‌نوشته‌ها، مدارک و منابع تاریخی", Icons.Default.Description, navy) { onNavigate("اسناد") } }
        item { MenuCard("خاطرات و روایت‌ها", "گفته‌های خانواده‌ها و همرزمان با ذکر منبع", Icons.Default.MenuBook, navy) { onNavigate("خاطرات و روایت‌ها") } }
        item { MenuCard("خانواده‌های دو شهید", "معرفی سه خانواده دارای دو شهید", Icons.Default.FamilyRestroom, navy) { onNavigate("خانواده‌های دو شهید") } }
        item { MenuCard("مناطق عملیاتی", "روایت حضور شهدا در جبهه‌ها با اطلاعات مستند", Icons.Default.Map, navy) { onNavigate("مناطق عملیاتی") } }
        item { MenuCard("یادمان‌ها و مکان‌ها", "گلزار، محل‌های یادبود و نقشه مکان‌های تأییدشده", Icons.Default.LocationOn, navy) { onNavigate("یادمان‌ها و مکان‌ها") } }
        item { MenuCard("شهدای گمنام", "یادمان مستقل شهدای گمنام مدفون در مهاجران", Icons.Default.LocalFlorist, navy) { onNavigate("شهدای گمنام") } }
        item { MenuCard("کتابخانه و منابع", "کتاب‌ها، خبرها و اسناد پژوهشی", Icons.Default.LibraryBooks, navy) { onNavigate("کتابخانه و منابع") } }
        item { MenuCard("مشارکت مردمی", "مسیر ارسال خاطره، عکس، سند و اصلاح اطلاعات", Icons.Default.VolunteerActivism, navy) { onNavigate("مشارکت مردمی") } }
        item { MenuCard("تنظیمات برنامه", "ظاهر، اعلان‌ها، نمایش و حریم خصوصی", Icons.Default.Settings, navy) { onNavigate("تنظیمات") } }
        item { MenuCard("راهنما و حریم خصوصی", "روش استفاده، اعتبار منابع و حقوق کاربران", Icons.Default.Policy, navy) { onNavigate("راهنما و حریم خصوصی") } }
        item { MenuCard("درباره پروژه", "معرفی آرشیو و معیارهای اعتبارسنجی", Icons.Default.Info, navy) { onNavigate("درباره") } }
    }
}

@Composable
private fun HomeDailyVerseCard(navy: Color, gold: Color, onOpen: () -> Unit) {
    val day = java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_YEAR)
    val today = dailyWisdoms[(day - 1) % dailyWisdoms.size]
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onOpen() },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF142638)),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Column(
            Modifier.fillMaxWidth().padding(18.dp),
            horizontalAlignment = Alignment.End
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Surface(color = Color.White.copy(alpha = .12f), shape = RoundedCornerShape(50)) {
                    Text("قرآن کریم", color = Color.White, fontSize = 10.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                }
                Spacer(Modifier.weight(1f))
                Text("آیه امروز", color = gold, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(13.dp))
            Text(today.verse, color = Color.White, fontSize = 23.sp,
                lineHeight = 40.sp, textAlign = TextAlign.Right, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(9.dp))
            Text(today.verseMeaning, color = Color.White.copy(alpha = .92f),
                fontSize = 13.sp, lineHeight = 24.sp, textAlign = TextAlign.Right)
            Spacer(Modifier.height(9.dp))
            Text(today.verseSource, color = gold, fontSize = 10.sp, textAlign = TextAlign.Right)
            Spacer(Modifier.height(8.dp))
            Text("برای مشاهده حدیث روز و آرشیو، لمس کنید ←",
                color = Color.White.copy(alpha = .85f), fontSize = 11.sp)
        }
    }
}

@Composable
private fun StatCard(number: String, label: String, modifier: Modifier, navy: Color) {
    Column(modifier.background(MaterialTheme.colorScheme.surface, RoundedCornerShape(14.dp)).padding(vertical = 14.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(number, color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
    }
}

@Composable
private fun MenuCard(title: String, subtitle: String, icon: androidx.compose.ui.graphics.vector.ImageVector, navy: Color, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onClick() },
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 13.dp), verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = RoundedCornerShape(12.dp), color = Color(0xFFC6A45B).copy(alpha = .16f), modifier = Modifier.size(44.dp)) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(icon, contentDescription = null, tint = Color(0xFF9A7737), modifier = Modifier.size(25.dp))
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                Text(title, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 16.sp)
            }
            Spacer(Modifier.width(8.dp))
            Icon(Icons.Default.ChevronLeft, contentDescription = null, tint = Color(0xFFC6A45B))
        }
    }
}

@Composable
private fun SectionCard(title: String, body: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp).background(MaterialTheme.colorScheme.surface, RoundedCornerShape(12.dp)).padding(14.dp), horizontalAlignment = Alignment.End) {
        Text(title, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onSurface)
        Text(body, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Right, fontSize = 12.sp, lineHeight = 21.sp)
    }
}

internal fun displayDigits(value: String, enabled: Boolean): String {
    if (!enabled) return value
    return value.map { char -> if (char in '0'..'9') "۰۱۲۳۴۵۶۷۸۹"[char - '0'] else char }.joinToString("")
}

private fun normalizeSearchText(value: String): String {
    return value
        .lowercase()
        .replace('ي', 'ی')
        .replace('ى', 'ی')
        .replace('ك', 'ک')
        .replace('ۀ', 'ه')
        .replace('ة', 'ه')
        .replace(Regex("[\\u064B-\\u065F\\u0670]"), "")
        .replace(Regex("[\\u200C\\u200F\\u202A-\\u202E]"), "")
        .replace(Regex("\\s+"), " ")
        .trim()
}

@Composable
private fun MartyrsPage(
    navy: Color,
    query: String,
    favoriteIds: Set<String>,
    persianDigits: Boolean,
    onQuery: (String) -> Unit,
    onSelect: (Martyr) -> Unit,
    onToggleFavorite: (String) -> Unit
) {
    val uriHandler = LocalUriHandler.current
    var activeFilter by remember { mutableStateOf("همه") }
    val filters = listOf("همه", "علاقه‌مندی‌ها", "سردار شاخص", "جاویدالاثر", "طلبه شهید", "خانواده دو شهید")
    val normalizedQuery = normalizeSearchText(query)
    val filtered = martyrs.filter { martyr ->
        val searchableText = normalizeSearchText(listOf(martyr.name, martyr.id).plus(martyr.tags).joinToString(" "))
        val matchesQuery = normalizedQuery.isBlank() || searchableText.contains(normalizedQuery)
        val matchesTag = when (activeFilter) {
            "همه" -> true
            "علاقه‌مندی‌ها" -> martyr.id in favoriteIds
            else -> activeFilter in martyr.tags
        }
        matchesQuery && matchesTag
    }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).padding(16.dp)
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF142638)),
            elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp), horizontalAlignment = Alignment.End) {
                Text("گنجینه نام‌آوران مهاجران", color = Color(0xFFC6A45B), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("شهدای مهاجران", color = Color.White, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold)
                Text("یاد و نام ۵۸ شهید؛ هر نام، یک پرونده برای تکمیل و پاسداشت", color = Color.White.copy(alpha = .88f), fontSize = 11.sp, textAlign = TextAlign.Right)
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("فهرست اولیه مستند به گزارش یادواره", color = Color(0xFFE6D3A3), fontSize = 10.sp)
                    Spacer(Modifier.weight(1f))
                    Icon(Icons.Default.LocalFlorist, contentDescription = null, tint = Color(0xFFC6A45B), modifier = Modifier.size(28.dp))
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Surface(color = MaterialTheme.colorScheme.surface.copy(alpha = .96f), shape = RoundedCornerShape(14.dp)) {
            Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment = Alignment.End) {
                Text("مبنای فهرست و بررسی", color = navy, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text("اسامی اولیه بر پایه گزارش‌های یادواره ۵۸ شهید شهر مهاجران گردآوری شده‌اند. پرونده زندگی‌نامه، تصویر، تاریخ‌ها و پیوندهای خانوادگی هر شهید جداگانه نیازمند تطبیق و تکمیل است.", color = MaterialTheme.colorScheme.onSurface, fontSize = 10.sp, lineHeight = 18.sp, textAlign = TextAlign.Right)
                Spacer(Modifier.height(6.dp))
                Text("منبع ۱: خبرگزاری تسنیم، ۷ اسفند ۱۳۹۶  ↗", color = Color(0xFF315B78), fontSize = 10.sp, modifier = Modifier.clickable { uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1396/12/07/1667376/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D9%88-3-%D8%B3%D8%B1%D8%AF%D8%A7%D8%B1-%D8%B1%D8%B4%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF") })
                Text("منبع ۲: خبرگزاری تسنیم، ۱۹ بهمن ۱۳۹۷  ↗", color = Color(0xFF315B78), fontSize = 10.sp, modifier = Modifier.clickable { uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1397/11/19/1942736/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%AF%D8%B1-%D8%B4%D8%A8-%D8%B4%D9%87%D8%A7%D8%AF%D8%AA-%D8%AD%D8%B6%D8%B1%D8%AA-%D8%B2%D9%87%D8%B1%D8%A7-%D8%B3-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF") })
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("فهرست ۵۸ شهید", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Text("برای هر نام، عکس آرشیویِ قابل تطبیق یا طرح هنری یادبود و متن معرفی اولیه نمایش داده می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 17.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = query,
            onValueChange = onQuery,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            placeholder = { Text("جست‌وجوی نام، شناسه یا عنوان پرونده") },
            trailingIcon = {
                if (query.isNotBlank()) {
                    IconButton(onClick = { onQuery("") }) {
                        Icon(Icons.Default.Close, contentDescription = "پاک کردن جست‌وجو")
                    }
                } else {
                    Icon(Icons.Default.Search, contentDescription = "جست‌وجو")
                }
            }
        )
        Spacer(Modifier.height(8.dp))
        Text("دسته‌بندی پرونده‌ها", color = navy, fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            filters.take(3).forEach { filter ->
                FilterChip(selected = activeFilter == filter, onClick = { activeFilter = filter }, label = { Text(filter, fontSize = 10.sp) })
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            filters.drop(3).forEach { filter ->
                FilterChip(selected = activeFilter == filter, onClick = { activeFilter = filter }, label = { Text(filter, fontSize = 10.sp) })
            }
        }
        Text(displayDigits(filtered.size.toString(), persianDigits) + " پرونده", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Text("ذخیره‌شده روی همین گوشی: ${favoriteIds.size} شهید", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Spacer(Modifier.height(6.dp))
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (filtered.isEmpty()) {
                item {
                    Column(
                        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface, RoundedCornerShape(14.dp)).padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Icon(Icons.Default.SearchOff, contentDescription = null, tint = Color.Gray, modifier = Modifier.size(30.dp))
                        Spacer(Modifier.height(8.dp))
                        Text("موردی پیدا نشد", color = navy, fontWeight = FontWeight.Bold)
                        Text("املای نام یا دسته‌بندی را بررسی کنید یا جست‌وجو را پاک کنید.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, textAlign = TextAlign.Center)
                    }
                }
            } else {
                items(filtered) { martyr ->
                    Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface, RoundedCornerShape(12.dp)).padding(horizontal = 6.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        IconButton(onClick = { onToggleFavorite(martyr.id) }) {
                            Icon(
                                if (martyr.id in favoriteIds) Icons.Default.Star else Icons.Default.StarBorder,
                                contentDescription = if (martyr.id in favoriteIds) "حذف از علاقه‌مندی‌ها" else "افزودن به علاقه‌مندی‌ها",
                                tint = if (martyr.id in favoriteIds) Color(0xFFC6A45B) else Color.Gray
                            )
                        }
                        Icon(Icons.Default.ChevronLeft, contentDescription = null, tint = Color(0xFFC6A45B))
                        Spacer(Modifier.weight(1f))
                        Row(
                            Modifier.weight(5f).clickable { onSelect(martyr) }.padding(horizontal = 6.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f).padding(end = 8.dp), horizontalAlignment = Alignment.End) {
                                Text(martyr.name, color = navy, fontWeight = FontWeight.SemiBold)
                                Text(martyr.id + if (martyr.tags.isNotEmpty()) " • " + martyr.tags.joinToString("، ") else "", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
                                Text(martyrShortDescription(martyr), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 9.sp, maxLines = 2, lineHeight = 13.sp)
                            }
                            val photoUrl = archivalPhotoUrl(martyr.name)
                            if (photoUrl != null) {
                                ArchivalPhotoPreview(photoUrl, "تصویر آرشیوی ${martyr.name}", Modifier.size(66.dp))
                            } else {
                                MemorialArtworkTile(martyr.name, Modifier.size(66.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}


@Composable
private fun QuranKhatmPage(navy: Color, gold: Color, persianDigits: Boolean) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("quran_khatm_local", android.content.Context.MODE_PRIVATE) }
    var reader by remember { mutableStateOf("") }
    var startPage by remember { mutableStateOf("") }
    var endPage by remember { mutableStateOf("") }
    var dedication by remember { mutableStateOf("به نیابت از همه شهدای مهاجران") }
    var totalPages by remember { mutableIntStateOf(prefs.getInt("total_pages", 0).coerceAtLeast(0)) }
    var completedKhatms by remember { mutableIntStateOf(prefs.getInt("completed_khatms", 0).coerceAtLeast(0)) }
    var coveredPages by remember {
        mutableStateOf(prefs.getStringSet("covered_pages", emptySet())?.mapNotNull { it.toIntOrNull() }?.toSet() ?: emptySet())
    }
    var records by remember { mutableStateOf(prefs.getString("records", "") ?: "") }
    var validationMessage by remember { mutableStateOf("") }
    var canUndo by remember { mutableStateOf(prefs.contains("undo_total_pages")) }
    val remaining = QuranKhatmCoverage.PAGE_COUNT - coveredPages.size
    val nextSuggestedStart = (1..QuranKhatmCoverage.PAGE_COUNT).firstOrNull { it !in coveredPages } ?: 0

    fun normalizeDigits(value: String): String = value.filter { it.isDigit() }.map { ch ->
        when (ch) {
            in '۰'..'۹' -> ('0'.code + (ch.code - '۰'.code)).toChar()
            in '٠'..'٩' -> ('0'.code + (ch.code - '٠'.code)).toChar()
            else -> ch
        }
    }.joinToString("").take(3)

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), horizontalAlignment = Alignment.End) {
        Text("ختم قرآن کریم", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("سهمی از تلاوت؛ با ثبت بازه صفحات، پوشش واقعی قرآن محاسبه می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        Spacer(Modifier.height(14.dp))
        SectionCard("نیت و هدف", "هر فرد می‌تواند بخشی از قرآن را بخواند و ثواب آن را به نیابت از یک شهید یا همه شهدای مهاجران هدیه کند. برای جلوگیری از دوباره‌شماری، شماره صفحه آغاز و پایان ثبت می‌شود.")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatCard(displayDigits(completedKhatms.toString(), persianDigits), "ختم کاملِ پوشش‌شده", Modifier.weight(1f), navy)
            StatCard(displayDigits(totalPages.toString(), persianDigits), "صفحه تلاوت تجمیعی", Modifier.weight(1f), navy)
        }
        Text("پوشش ختم جاری: ${displayDigits(coveredPages.size.toString(), persianDigits)} از ${displayDigits("604", persianDigits)} صفحه یکتا", color = navy, fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        LinearProgressIndicator(progress = coveredPages.size / 604f, modifier = Modifier.fillMaxWidth(), color = gold)
        Text("صفحات باقی‌مانده برای تکمیل این دور: ${displayDigits(remaining.toString(), persianDigits)}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        Text("پیشرفت این دور: ${displayDigits((coveredPages.size * 100f / QuranKhatmCoverage.PAGE_COUNT).toInt().toString(), persianDigits)}٪", color = gold, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = reader,
            onValueChange = { reader = it.take(50) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("نام قاری (اختیاری)") }
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = dedication,
            onValueChange = { dedication = it.take(100) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("به نیابت از") }
        )
        var mode by remember { mutableStateOf("page") }
        var showManualRange by remember { mutableStateOf(false) }
        var openSurah by remember { mutableIntStateOf(1) }
        val surahs = listOf("فاتحه","بقره","آل‌عمران","نساء","مائده","انعام","اعراف","انفال","توبه","یونس","هود","یوسف","رعد","ابراهیم","حجر","نحل","اسراء","کهف","مریم","طه","انبیاء","حج","مؤمنون","نور","فرقان","شعراء","نمل","قصص","عنکبوت","روم","لقمان","سجده","احزاب","سبأ","فاطر","یس","صافات","ص","زمر","غافر","فصلت","شوری","زخرف","دخان","جاثیه","احقاف","محمد","فتح","حجرات","ق","ذاریات","طور","نجم","قمر","رحمن","واقعه","حدید","مجادله","حشر","ممتحنه","صف","جمعه","منافقون","تغابن","طلاق","تحریم","ملک","قلم","حاقه","معارج","نوح","جن","مزمل","مدثر","قیامت","انسان","مرسلات","نبأ","نازعات","عبس","تکویر","انفطار","مطففین","انشقاق","بروج","طارق","اعلی","غاشیه","فجر","بلد","شمس","لیل","ضحی","شرح","تین","علق","قدر","بینه","زلزله","عادیات","قارعه","تکاثر","عصر","همزه","فیل","قریش","ماعون","کوثر","کافرون","نصر","مسد","اخلاص","فلق","ناس")
        val surahStarts = listOf(1,2,50,77,106,128,151,177,187,208,221,235,249,255,262,267,282,293,305,312,322,332,342,350,359,367,377,385,396,404,411,415,418,428,434,440,446,453,458,467,477,483,489,496,499,502,507,511,515,518,520,523,526,528,531,534,537,542,545,549,551,553,554,556,558,560,562,564,566,568,570,572,574,575,577,578,580,582,583,585,586,587,587,589,590,591,591,592,593,594,595,595,596,596,597,597,598,598,599,599,600,600,601,601,601,602,602,602,603,603,603,604,604,604)
        fun saveSelectedPages(selected: Set<Int>, title: String) {
            val fresh = selected.filter { it in 1..604 && it !in coveredPages }.toSet()
            if (fresh.isEmpty()) { validationMessage = "این بخش قبلاً ثبت شده است."; return }
            var next = coveredPages
            var finished = false
            fresh.sorted().forEach { p -> val result = QuranKhatmCoverage.addRange(next,p,p); next = result.coveredPages; if (result.completed) finished = true }
            val total = totalPages + fresh.size
            val completed = completedKhatms + if (finished) 1 else 0
            val line = "${reader.ifBlank { "قاری گرامی" }} | " + title + " | " + fresh.size + " صفحه تازه | " + dedication
            val nextRecords = listOf(line,records).filter { it.isNotBlank() }.take(30).joinToString("\n")
            val ok = prefs.edit().putInt("undo_total_pages",totalPages).putString("undo_records",records)
                .putStringSet("undo_covered_pages",coveredPages.map { it.toString() }.toSet())
                .putInt("undo_completed_khatms",completedKhatms).putInt("total_pages",total)
                .putInt("completed_khatms",completed).putStringSet("covered_pages",next.map { it.toString() }.toSet())
                .putString("records",nextRecords).commit()
            if (ok) { totalPages=total; completedKhatms=completed; coveredPages=next; records=nextRecords; canUndo=true
                validationMessage=if(finished) "ختم کامل ثبت شد؛ همه گزینه‌ها برای دور بعد خاکستری شدند." else title+" ثبت شد." }
            else validationMessage="ذخیره‌سازی ناموفق بود."
        }
        Spacer(Modifier.height(14.dp))
        Card(Modifier.fillMaxWidth(), shape=RoundedCornerShape(20.dp)) {
            Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment=Alignment.End) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement=Arrangement.End, verticalAlignment=Alignment.CenterVertically) {
                    Text("روش انتخاب قرائت",fontWeight=FontWeight.Bold,color=navy)
                    Spacer(Modifier.width(6.dp)); Icon(Icons.Default.MenuBook,null,tint=gold)
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick={mode="juz"},modifier=Modifier.weight(1f),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(mode=="juz") Color(0xFF142638) else Color.LightGray,contentColor=if(mode=="juz") Color.White else navy)) { Icon(Icons.Default.Bookmark,null); Text("انتخاب جزء") }
                    OutlinedButton(onClick={mode="page"},modifier=Modifier.weight(1f),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(mode=="page") Color(0xFF142638) else Color.LightGray,contentColor=if(mode=="page") Color.White else navy)) { Icon(Icons.Default.GridView,null); Text("انتخاب صفحه") }
                }
                if(mode=="juz") {
                    Text("جزءهای خوانده‌نشده خاکستری و جزءهای تکمیل‌شده سبز می‌شوند.",fontSize=11.sp,color=MaterialTheme.colorScheme.onSurfaceVariant)
                    val starts=listOf(1,22,42,62,82,102,121,142,162,182,201,222,242,262,282,302,322,342,362,382,402,422,442,462,482,502,522,542,562,582)
                    starts.chunked(5).forEachIndexed { ri,row -> Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(5.dp)) {
                        row.forEachIndexed { ci,from -> val n=ri*5+ci+1; val to=if(n==30)604 else starts[n]-1; val done=(from..to).all{it in coveredPages}
                            OutlinedButton(onClick={if(!done)saveSelectedPages((from..to).toSet(),"جزء $n")},modifier=Modifier.weight(1f).heightIn(min=46.dp),contentPadding=PaddingValues(1.dp),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(done) Color(0xFF28734A) else Color(0xFFE2E2E2),contentColor=if(done) Color.White else Color.DarkGray)) { Column(horizontalAlignment=Alignment.CenterHorizontally){Icon(if(done) Icons.Default.CheckCircle else Icons.Default.Circle,null,Modifier.size(15.dp));Text("جزء "+displayDigits(n.toString(),persianDigits),fontSize=10.sp)} }
                        }; repeat(5-row.size){Spacer(Modifier.weight(1f))}
                    } }
                } else {
                    Text("نام هر سوره را لمس کنید تا صفحه‌های مربوط به آن باز شود.",fontSize=11.sp,color=MaterialTheme.colorScheme.onSurfaceVariant)
                    surahs.forEachIndexed { i,name ->
                        val from=surahStarts[i]; val nextStart=surahStarts.drop(i+1).firstOrNull{it>from}?:605; val to=(nextStart-1).coerceAtLeast(from)
                        val pages=(from..to).toList(); val expanded=openSurah==i+1; val done=pages.all{it in coveredPages}
                        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(if(expanded) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.surface).clickable{openSurah=if(expanded)0 else i+1}.padding(9.dp),verticalAlignment=Alignment.CenterVertically) {
                            Icon(if(done) Icons.Default.CheckCircle else if(expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,null,tint=if(done) Color(0xFF28734A) else gold)
                            Spacer(Modifier.weight(1f)); Text(name,color=if(done) Color(0xFF28734A) else MaterialTheme.colorScheme.onSurface,fontWeight=FontWeight.SemiBold)
                            Spacer(Modifier.width(8.dp)); Text(displayDigits(from.toString(),persianDigits)+"–"+displayDigits(to.toString(),persianDigits),fontSize=10.sp,color=MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if(expanded) pages.chunked(6).forEach { chunk -> Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(4.dp)) {
                            chunk.forEach { p -> val selected=p in coveredPages
                                OutlinedButton(onClick={if(!selected)saveSelectedPages(setOf(p),"سوره $name، صفحه $p")},modifier=Modifier.weight(1f).heightIn(min=38.dp),contentPadding=PaddingValues(0.dp),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(selected) Color(0xFF28734A) else Color(0xFFE2E2E2),contentColor=if(selected) Color.White else Color.DarkGray)) { Text(displayDigits(p.toString(),persianDigits),fontSize=11.sp) }
                            }; repeat(6-chunk.size){Spacer(Modifier.weight(1f))}
                        } }
                        HorizontalDivider(color=MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }
        }
        if(validationMessage.isNotBlank()) Text(validationMessage,color=if(validationMessage.contains("ثبت")||validationMessage.contains("ختم")) Color(0xFF28734A) else MaterialTheme.colorScheme.error,fontSize=12.sp,modifier=Modifier.fillMaxWidth(),textAlign=TextAlign.End)
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = { showManualRange = !showManualRange },
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(if (showManualRange) Icons.Default.ExpandLess else Icons.Default.EditNote, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            Text(if (showManualRange) "بستن ثبت دستی" else "ثبت دستی بازه صفحات")
        }
        if (showManualRange) {
            if (nextSuggestedStart > 0) {
                OutlinedButton(onClick = {
                    startPage = nextSuggestedStart.toString()
                    endPage = minOf(nextSuggestedStart + 19, QuranKhatmCoverage.PAGE_COUNT).toString()
                    validationMessage = ""
                }, modifier = Modifier.fillMaxWidth()) { Text("انتخاب ۲۰ صفحه بعدی از صفحه ${displayDigits(nextSuggestedStart.toString(), persianDigits)}") }
            } else {
                SectionCard("آفرین؛ این دور کامل شد", "تمام ۶۰۴ صفحه یکتا پوشش داده شده است. ثبت بعدی در دور تازه محاسبه می‌شود.")
            }
            Spacer(Modifier.height(14.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = endPage,onValueChange = { endPage = normalizeDigits(it); validationMessage = "" },modifier = Modifier.weight(1f),singleLine = true,label = { Text("تا صفحه (۱ تا ۶۰۴)") })
                OutlinedTextField(value = startPage,onValueChange = { startPage = normalizeDigits(it); validationMessage = "" },modifier = Modifier.weight(1f),singleLine = true,label = { Text("از صفحه") })
            }
            Spacer(Modifier.height(10.dp))
            Button(onClick = {
                val from = startPage.toIntOrNull()
                val to = endPage.toIntOrNull()
                when {
                    from == null || to == null || from !in 1..604 || to !in 1..604 || from > to ->
                        validationMessage = "بازه معتبر وارد کنید؛ صفحه آغاز و پایان باید بین ۱ تا ۶۰۴ باشد."
                    totalPages > Int.MAX_VALUE - (to - from + 1) ->
                        validationMessage = "عدد کل صفحات بیش از حد مجاز است."
                    else -> {
                        val update = QuranKhatmCoverage.addRange(coveredPages, from, to)
                        val overlap = (to - from + 1) - update.newlyCoveredPages
                        val nextTotalPages = totalPages + (to - from + 1)
                        val nextCompletedKhatms = completedKhatms + if (update.completed) 1 else 0
                        val line = "${reader.ifBlank { "قاری گرامی" }} | صفحات $from تا $to | ${dedication.ifBlank { "به نیابت از همه شهدا" }} | ${update.newlyCoveredPages} صفحه یکتا"
                        val nextRecords = listOf(line, records).filter { it.isNotBlank() }.take(30).joinToString("\n")
                        val saved = prefs.edit()
                            .putInt("undo_total_pages", totalPages)
                            .putString("undo_records", records)
                            .putStringSet("undo_covered_pages", coveredPages.map { it.toString() }.toSet())
                            .putInt("undo_completed_khatms", completedKhatms)
                            .putInt("total_pages", nextTotalPages)
                            .putInt("completed_khatms", nextCompletedKhatms)
                            .putStringSet("covered_pages", update.coveredPages.map { it.toString() }.toSet())
                            .putString("records", nextRecords)
                            .commit()
                        if (saved) {
                            totalPages = nextTotalPages
                            completedKhatms = nextCompletedKhatms
                            coveredPages = update.coveredPages
                            records = nextRecords
                            canUndo = true
                            startPage = ""
                            endPage = ""
                            validationMessage = if (update.completed) {
                                "ثبت شد؛ با تکمیل پوشش هر ۶۰۴ صفحه، یک ختم کامل ثبت و دور بعد آغاز شد."
                            } else {
                                "ثبت شد؛ ${update.newlyCoveredPages} صفحه جدید به پوشش اضافه شد" +
                                    if (overlap > 0) " و $overlap صفحه قبلاً پوشش داده شده بود." else "."
                            }
                        } else {
                            validationMessage = "ثبت در حافظه دستگاه ناموفق بود؛ اطلاعات قبلی تغییر نکرد."
                        }
                    }
                }
            }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF142638))) {
                Text("ثبت بازه صفحات قرائت‌شده", color = Color.White)
            }
        }
        if (canUndo) {
            Spacer(Modifier.height(6.dp))
            OutlinedButton(onClick = {
                totalPages = prefs.getInt("undo_total_pages", totalPages).coerceAtLeast(0)
                records = prefs.getString("undo_records", records) ?: ""
                coveredPages = prefs.getStringSet("undo_covered_pages", emptySet())?.mapNotNull { it.toIntOrNull() }?.toSet() ?: emptySet()
                completedKhatms = prefs.getInt("undo_completed_khatms", completedKhatms).coerceAtLeast(0)
                prefs.edit().putInt("total_pages", totalPages).putString("records", records)
                    .putStringSet("covered_pages", coveredPages.map { it.toString() }.toSet())
                    .putInt("completed_khatms", completedKhatms)
                    .remove("undo_total_pages").remove("undo_records")
                    .remove("undo_covered_pages").remove("undo_completed_khatms").apply()
                canUndo = false
                validationMessage = "آخرین ثبت بازگردانی شد."
            }, modifier = Modifier.fillMaxWidth()) { Text("بازگردانی آخرین ثبت") }
        }
        Spacer(Modifier.height(12.dp))
        SectionCard("گزارش مشارکت", if (records.isBlank()) "هنوز قرائتی در این دستگاه ثبت نشده است." else records)
        SectionCard("شفافیت آمار", "این آمار فقط روی همین دستگاه ذخیره می‌شود و گزارش سراسری همه کاربران نیست. ختم کامل جدید فقط زمانی ثبت می‌شود که تمام ۶۰۴ صفحه یکتا در یک دور پوشش داده شوند. سوابق نسخه‌های قدیمی فقط تعداد صفحات تجمیعی را دارند و نمی‌توان از روی آن‌ها پوشش دقیق صفحات یا ختم کامل را اثبات کرد.")
        Text("مبنای محاسبه: ۶۰۴ صفحه برای هر دور؛ شماره صفحه باید مطابق مصحف مورد استفاده باشد. قرآن‌هایی با صفحه‌بندی متفاوت ممکن است به تطبیق جداگانه نیاز داشته باشند.", color = gold, fontSize = 11.sp)
    }
}

private data class DailyWisdom(
    val verse: String, val verseMeaning: String, val verseSource: String,
    val hadith: String, val hadithMeaning: String, val hadithSource: String
)

private val dailyWisdoms = listOf(
    DailyWisdom("فَإِنَّ مَعَ الْعُسْرِ يُسْرًا", "پس بی‌تردید همراه دشواری، آسانی است.", "قرآن کریم، سوره شرح، آیه ۵", "إِنَّمَا الْأَعْمَالُ بِالنِّيَّاتِ", "ارزش و پاداش کارها به نیت‌ها بستگی دارد.", "صحیح بخاری، حدیث ۱؛ صحیح مسلم، حدیث ۱۹۰۷"),
    DailyWisdom("أَلَا بِذِكْرِ اللَّهِ تَطْمَئِنُّ الْقُلُوبُ", "آگاه باشید که دل‌ها با یاد خدا آرام می‌گیرد.", "قرآن کریم، سوره رعد، آیه ۲۸", "خَيْرُكُمْ مَنْ تَعَلَّمَ الْقُرْآنَ وَعَلَّمَهُ", "بهترین شما کسی است که قرآن را بیاموزد و آن را آموزش دهد.", "صحیح بخاری، حدیث ۵۰۲۷"),
    DailyWisdom("لَا تَقْنَطُوا مِنْ رَحْمَةِ اللَّهِ", "از رحمت خدا ناامید نشوید.", "قرآن کریم، سوره زمر، آیه ۵۳", "الْكَلِمَةُ الطَّيِّبَةُ صَدَقَةٌ", "سخن نیکو، صدقه است.", "صحیح بخاری، حدیث ۲۹۸۹؛ صحیح مسلم، حدیث ۱۰۰۹"),
    DailyWisdom("إِنَّ اللَّهَ مَعَ الصَّابِرِينَ", "همانا خداوند با شکیبایان است.", "قرآن کریم، سوره بقره، آیه ۱۵۳", "يَسِّرُوا وَلَا تُعَسِّرُوا، وَبَشِّرُوا وَلَا تُنَفِّرُوا", "آسان بگیرید و سخت نگیرید؛ مژده دهید و مردم را گریزان نکنید.", "صحیح بخاری، حدیث ۶۹؛ صحیح مسلم، حدیث ۱۷۳۴"),
    DailyWisdom("وَقُلْ رَبِّ زِدْنِي عِلْمًا", "و بگو: پروردگارا، بر دانشم بیفزا.", "قرآن کریم، سوره طه، آیه ۱۱۴", "مَنْ لَا يَرْحَمُ لَا يُرْحَمُ", "کسی که رحم نکند، مورد رحمت قرار نمی‌گیرد.", "صحیح بخاری، حدیث ۵۹۹۷؛ صحیح مسلم، حدیث ۲۳۱۸"),
    DailyWisdom("وَمَنْ يَتَوَكَّلْ عَلَى اللَّهِ فَهُوَ حَسْبُهُ", "هر کس بر خدا توکل کند، خدا برای او کافی است.", "قرآن کریم، سوره طلاق، آیه ۳", "لَا يُؤْمِنُ أَحَدُكُمْ حَتَّى يُحِبَّ لِأَخِيهِ مَا يُحِبُّ لِنَفْسِهِ", "ایمان کامل نمی‌شود مگر آن‌که برای برادرش همان را بخواهد که برای خود می‌خواهد.", "صحیح بخاری، حدیث ۱۳؛ صحیح مسلم، حدیث ۴۵"),
    DailyWisdom("فَاذْكُرُونِي أَذْكُرْكُمْ", "پس مرا یاد کنید تا شما را یاد کنم.", "قرآن کریم، سوره بقره، آیه ۱۵۲", "مَنْ كَانَ يُؤْمِنُ بِاللَّهِ وَالْيَوْمِ الْآخِرِ فَلْيَقُلْ خَيْرًا أَوْ لِيَصْمُتْ", "هر کس به خدا و روز قیامت ایمان دارد، سخن نیک بگوید یا سکوت کند.", "صحیح بخاری، حدیث ۶۰۱۸؛ صحیح مسلم، حدیث ۴۷")
)

@Composable
private fun DailyWisdomPage(navy: Color, gold: Color) {
    val day = java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_YEAR)
    val todayIndex = (day - 1) % dailyWisdoms.size
    var selectedIndex by remember { mutableIntStateOf(todayIndex) }
    val today = dailyWisdoms[selectedIndex]
    val uriHandler = LocalUriHandler.current
    val cream = MaterialTheme.colorScheme.background
    val softGold = MaterialTheme.colorScheme.surfaceVariant
    val ink = MaterialTheme.colorScheme.onSurface

    Column(
        Modifier.fillMaxSize()
            .background(cream)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.End
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(26.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF142638)),
            elevation = CardDefaults.cardElevation(defaultElevation = 6.dp)
        ) {
            Box(Modifier.fillMaxWidth()) {
                Icon(Icons.Default.AutoStories, contentDescription = null, tint = Color.White.copy(alpha = .07f), modifier = Modifier.align(Alignment.BottomStart).size(112.dp).padding(10.dp))
                Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.End) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Surface(color = Color.White.copy(alpha = .13f), shape = RoundedCornerShape(50)) {
                            Text("هر روز با یک پیام نورانی", color = Color.White, fontSize = 10.sp, modifier = Modifier.padding(horizontal = 11.dp, vertical = 7.dp))
                        }
                        Spacer(Modifier.weight(1f))
                        Icon(Icons.Default.WbTwilight, contentDescription = null, tint = gold, modifier = Modifier.size(28.dp))
                    }
                    Spacer(Modifier.height(18.dp))
                    Text("گنجینه نور", color = gold, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text("آیه و حدیث روز", color = Color.White, fontSize = 27.sp, fontWeight = FontWeight.ExtraBold)
                    Text("اندکی مکث؛ یک آیه، یک حدیث، یک قدم به سوی روشنایی", color = Color.White.copy(alpha = .84f), fontSize = 11.sp, lineHeight = 20.sp, textAlign = TextAlign.End)
                    Spacer(Modifier.height(14.dp))
                    Surface(color = softGold, shape = RoundedCornerShape(50)) {
                        Text("برگ ${selectedIndex + 1} از ${dailyWisdoms.size}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = 10.sp, modifier = Modifier.padding(horizontal = 13.dp, vertical = 6.dp))
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { selectedIndex = (selectedIndex + 1) % dailyWisdoms.size }) {
                    Text("روز بعد", color = navy)
                }
                Spacer(Modifier.weight(1f))
                Text("مرور برگ‌های موجود", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                Spacer(Modifier.weight(1f))
                TextButton(onClick = { selectedIndex = Math.floorMod(selectedIndex - 1, dailyWisdoms.size) }) {
                    Text("روز قبل", color = navy)
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF173F3B)),
            elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
        ) {
            Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.End) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("کلام خداوند", color = Color.White.copy(alpha = .75f), fontSize = 10.sp)
                    Spacer(Modifier.weight(1f))
                    Icon(Icons.Default.Mosque, contentDescription = null, tint = Color(0xFFE6CF94), modifier = Modifier.size(21.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (selectedIndex == todayIndex) "آیه امروز" else "آیه منتخب", color = Color(0xFFE6CF94), fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(18.dp))
                Text("﴿ ${today.verse} ﴾", color = Color.White, fontSize = 25.sp, lineHeight = 46.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth(), fontWeight = FontWeight.Medium)
                Spacer(Modifier.height(16.dp))
                Surface(color = Color.White.copy(alpha = .10f), shape = RoundedCornerShape(16.dp)) {
                    Text(today.verseMeaning, color = Color.White, fontSize = 14.sp, lineHeight = 27.sp, textAlign = TextAlign.End, modifier = Modifier.fillMaxWidth().padding(14.dp))
                }
                Spacer(Modifier.height(12.dp))
                Text(today.verseSource, color = Color(0xFFE6CF94), fontSize = 10.sp)
            }
        }

        Spacer(Modifier.height(13.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            elevation = CardDefaults.cardElevation(defaultElevation = 3.dp)
        ) {
            Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.End) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("چراغ راه زندگی", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
                    Spacer(Modifier.weight(1f))
                    Icon(Icons.Default.Favorite, contentDescription = null, tint = Color(0xFFB87962), modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (selectedIndex == todayIndex) "حدیث امروز" else "حدیث منتخب", color = navy, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(16.dp))
                Text("« ${today.hadith} »", color = navy, fontSize = 21.sp, lineHeight = 37.sp, textAlign = TextAlign.End, fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(13.dp))
                HorizontalDivider(color = gold.copy(alpha = .35f))
                Spacer(Modifier.height(12.dp))
                Text(today.hadithMeaning, color = ink, fontSize = 14.sp, lineHeight = 27.sp, textAlign = TextAlign.End)
                Spacer(Modifier.height(12.dp))
                Text(today.hadithSource, color = MaterialTheme.colorScheme.secondary, fontSize = 10.sp)
            }
        }

        Spacer(Modifier.height(18.dp))
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Surface(color = gold.copy(alpha = .16f), shape = RoundedCornerShape(50)) {
                Text(" ${dailyWisdoms.size} نمونه موجود ", color = navy, fontSize = 10.sp, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp))
            }
            Spacer(Modifier.weight(1f))
            Text("دفتر روزهای پیشین", color = navy, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        }
        Text("برای مرور، هر برگ را باز کنید و آیه و حدیث آن روز را بخوانید.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        dailyWisdoms.forEachIndexed { index, item ->
            if (index != selectedIndex) {
                Spacer(Modifier.height(9.dp))
                Card(modifier = Modifier.fillMaxWidth().clickable { selectedIndex = index }, shape = RoundedCornerShape(17.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text("برگ ${index + 1}", color = MaterialTheme.colorScheme.secondary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.weight(1f))
                            Text("آیه و حدیث", color = navy, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.width(5.dp))
                            Icon(Icons.Default.MenuBook, contentDescription = null, tint = gold, modifier = Modifier.size(17.dp))
                        }
                        Spacer(Modifier.height(10.dp))
                        Text(item.verse, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold, fontSize = 17.sp, lineHeight = 31.sp, textAlign = TextAlign.End)
                        Text(item.verseMeaning, color = ink, fontSize = 12.sp, lineHeight = 22.sp, textAlign = TextAlign.End)
                        Spacer(Modifier.height(9.dp))
                        HorizontalDivider(color = gold.copy(alpha = .25f))
                        Spacer(Modifier.height(9.dp))
                        Text(item.hadith, color = navy, fontSize = 14.sp, lineHeight = 25.sp, textAlign = TextAlign.End)
                        Text(item.hadithMeaning, color = ink, fontSize = 12.sp, lineHeight = 22.sp, textAlign = TextAlign.End)
                        Spacer(Modifier.height(6.dp))
                        Text("${item.verseSource} | ${item.hadithSource}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 9.sp, textAlign = TextAlign.End)
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Surface(color = softGold, shape = RoundedCornerShape(16.dp)) {
            Row(Modifier.fillMaxWidth().padding(13.dp), verticalAlignment = Alignment.Top) {
                Icon(Icons.Default.Info, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Column(horizontalAlignment = Alignment.End) {
                    Text("این نسخه ۷ نمونه درج‌شده دارد. با دکمه‌های روز قبل/بعد یا لمس برگ‌های دفتر می‌توانید میان همین نمونه‌ها جابه‌جا شوید. این آرشیو هنوز ۳۶۵ محتوای مستقل ندارد و متن تکراری به‌عنوان محتوای تازه معرفی نمی‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 19.sp, textAlign = TextAlign.End)
                    Spacer(Modifier.height(7.dp))
                    Text("منبع متن عربی آیات: Tanzil Project؛ متن قرآن در صورت افزودن کامل باید عیناً و بدون تغییر، همراه با اعلام منبع و پیوند آن درج شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 18.sp, textAlign = TextAlign.End)
                    Text("مشاهده شرایط استفاده تنزیل ↗", color = MaterialTheme.colorScheme.primary, fontSize = 10.sp, modifier = Modifier.clickable { uriHandler.openUri("https://tanzil.net/docs/Text_License") })
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}

private fun martyrShortDescription(martyr: Martyr): String {
    val known = when (martyr.name) {
        "حسن صوفی" -> "در منابع منتشرشده، از فرماندهان شاخص دفاع مقدس همدان معرفی شده است. زندگی‌نامه و جزئیات حضور او در جبهه در پرونده جداگانه آمده و برای نسخه نهایی باید با اسناد خانواده تطبیق شود."
        "محمدتقی ترکمنی" -> "نام او در فهرست شهدای مهاجران و میان سه سردار شاخص یادواره آمده است. این پرونده از محمدتقی ترکمانیِ مسئول روابط عمومی سپاه جدا نگه داشته شده و جزئیات فردی نیازمند سند مستقل است."
        "محمد الوندی" -> "در گزارش یادواره شهدای مهاجران در میان سه سردار شاخص شهر معرفی شده است. زندگی‌نامه مستقل و مشخصات فردی هنوز نیازمند گردآوری و تأیید است."
        "علی‌اکبر زنجانی" -> "از شهدای طلبه معرفی‌شده در یادواره مهاجران است. منابع موجود درباره تاریخ تولد و شهادت اختلاف دارند؛ تاریخ قطعی تا بررسی سند خانواده ثبت نمی‌شود."
        "قربانعلی عظیمی" -> "در گزارش یادواره به‌عنوان یکی از شهدای طلبه مهاجران معرفی شده است. اطلاعات تحصیلی، حوزوی و زندگی‌نامه در انتظار سند و روایت خانواده است."
        "مصطفی قنبری", "غدیر جمشیدی" -> "در گزارش یادواره در گروه شهدای جاویدالاثر مهاجران آمده است. جزئیات آخرین حضور و پرونده مفقودالاثری نیازمند تأیید خانواده و اسناد رسمی است."
        "قاسم عیوضی" -> "یک گزارش تصویری تسنیم، روایتی از امدادرسانی او به رزمنده مجروح جعفر لشکری در شلمچه منتشر کرده است. جزئیات دیگر زندگی‌نامه باید جداگانه مستند شود."
        else -> "نام این شهید در فهرست ۵۸ شهید یادواره مهاجران ثبت شده است. این پرونده برای حفظ نام و گردآوری زندگی‌نامه، خاطرات، وصیت‌نامه و تصاویر مستند ایجاد شده؛ جزئیات فردی هنوز نیازمند بررسی خانواده و اسناد معتبر است."
    }
    val tags = martyr.tags.takeIf { it.isNotEmpty() }?.joinToString("، ")?.let { " دسته‌بندی ثبت‌شده: $it." } ?: ""
    return known + tags
}

@Composable
private fun MemorialArtworkTile(name: String, modifier: Modifier = Modifier) {
    val initials = name.trim().split(Regex("\\s+")).take(2).mapNotNull { it.firstOrNull()?.toString() }.joinToString(" ")
    Box(
        modifier.clip(RoundedCornerShape(16.dp)).background(
            Brush.linearGradient(listOf(Color(0xFF132A3D), Color(0xFF345064), Color(0xFFB18A4A)))
        )
    ) {
        Icon(Icons.Default.LocalFlorist, contentDescription = null, tint = Color.White.copy(alpha = .10f), modifier = Modifier.align(Alignment.TopStart).size(58.dp))
        Icon(Icons.Default.Star, contentDescription = null, tint = Color(0xFFD8B86E).copy(alpha = .22f), modifier = Modifier.align(Alignment.BottomEnd).size(54.dp))
        Column(Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            Icon(Icons.Default.EmojiEvents, contentDescription = null, tint = Color(0xFFE7D19B), modifier = Modifier.size(25.dp))
            Text(initials, color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 14.sp, textAlign = TextAlign.Center)
            Text("یادبود هنری", color = Color(0xFFFFE7B0), fontSize = 8.sp)
        }
    }
}

private fun archivalPhotoUrl(name: String): String? = when (name) {
    "علی‌اکبر زنجانی" -> "https://veblogmajid.persiangig.com/image/%D8%B4%D9%87%DB%8C%D8%AF%20%D8%B9%D9%84%DB%8C%20%D8%A7%DA%A9%D8%A8%D8%B1%20%D8%B2%D9%86%D8%AC%D8%A7%D9%86%DB%8C%20%D8%A7%D8%B2%20%D8%B4%D9%87%D8%AF%D8%A7%DB%8C%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86.jpg"
    "محسن خلجی" -> "https://veblogmajid.persiangig.com/image/%D8%B4%D9%87%DB%8C%D8%AF%20%D8%A8%D8%B2%D8%B1%DA%AF%D9%88%D8%A7%D8%B1%20%D9%85%D8%AD%D8%B3%D9%86%20%D8%AE%D9%84%D8%AC%DB%8C%20%D8%A7%D8%B2%20%D8%B4%D9%87%D8%AF%D8%A7%DB%8C%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86.jpg"
    "قاسم عیوضی" -> "https://newsmedia.tasnimmedia.com/Tasnim/Uploaded/Image/139207021124582941227885.jpg"
    else -> null
}

@Composable
private fun ArchivalPhotoPreview(url: String, title: String, modifier: Modifier = Modifier) {
    SubcomposeAsyncImage(
        model = url,
        contentDescription = title,
        modifier = modifier.clip(RoundedCornerShape(14.dp)).background(MaterialTheme.colorScheme.surfaceVariant),
        contentScale = ContentScale.Crop,
        loading = {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = Color(0xFFC6A45B), modifier = Modifier.size(24.dp))
            }
        },
        error = {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(Icons.Default.BrokenImage, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("تصویر از میزبان دریافت نشد", fontSize = 9.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    )
}

@Composable
private fun GalleryPage(navy: Color, gold: Color, onAddForReview: () -> Unit) {
    val uriHandler = LocalUriHandler.current
    data class ArchivePhoto(val title: String, val url: String, val note: String)
    val archiveUrl = "https://yaransaleh.blogfa.com/category/13"
    val archivePhotos = listOf(
        ArchivePhoto(
            "روایت تصویری قاسم عیوضی و جعفر لشکری",
            "https://newsmedia.tasnimmedia.com/Tasnim/Uploaded/Image/139207021124582941227885.jpg",
            "گزارش تسنیم: قاسم عیوضی در شلمچه، جعفر لشکری مجروح را به اورژانس رساند و هنگام بازگشت شهید شد؛ عکاس محمود بدرفر. تصویر خبری؛ بازنشر رسمی نیازمند بررسی حقوق اثر."
        ),
        ArchivePhoto(
            "شهید علی‌اکبر زنجانی",
            "https://veblogmajid.persiangig.com/image/%D8%B4%D9%87%DB%8C%D8%AF%20%D8%B9%D9%84%DB%8C%20%D8%A7%DA%A9%D8%A8%D8%B1%20%D8%B2%D9%86%D8%AC%D8%A7%D9%86%DB%8C%20%D8%A7%D8%B2%20%D8%B4%D9%87%D8%AF%D8%A7%DB%8C%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86.jpg",
            "عنوان تصویر در آرشیو محلی؛ نیازمند تأیید نهایی خانواده و اجازه بازنشر"
        ),
        ArchivePhoto(
            "شهید محسن خلجی",
            "https://veblogmajid.persiangig.com/image/%D8%B4%D9%87%DB%8C%D8%AF%20%D8%A8%D8%B2%D8%B1%DA%AF%D9%88%D8%A7%D8%B1%20%D9%85%D8%AD%D8%B3%D9%86%20%D8%AE%D9%84%D8%AC%DB%8C%20%D8%A7%D8%B2%20%D8%B4%D9%87%D8%AF%D8%A7%DB%8C%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86.jpg",
            "آرشیو چند تصویر با عنوان شهید محسن خلجی دارد؛ تطبیق نسخه و اجازه انتشار لازم است"
        ),
        ArchivePhoto(
            "دوران نوجوانی شهید محسن خلجی",
            "https://veblogmajid.persiangig.com/image/%D8%AF%D9%88%D8%B1%D8%A7%D9%86%20%D9%86%D9%88%D8%AC%D9%88%D8%A7%D9%86%DB%8C%20%D8%B4%D9%87%DB%8C%D8%AF%20%D9%85%D8%AD%D8%B3%D9%86%20%D8%AE%D9%84%D8%AC%DB%8C1.jpg",
            "عنوان تصویر در آرشیو محلی؛ تطبیق تصویر و اجازه بازنشر لازم"
        ),
        ArchivePhoto(
            "رزمندگان مهاجران",
            "https://shohadayemohajeran55.persiangig.com/image/%D8%B1%D8%B2%D9%85%D9%86%D8%AF%DA%AF%D8%A7%D9%86%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86.jpg",
            "عکس گروهی با عنوان محلی؛ افراد حاضر شناسایی نشده‌اند و به هیچ پرونده فردی منتسب نیست"
        ),
        ArchivePhoto(
            "شهید رضا سلیمانی",
            "https://veblogmajid.persiangig.com/image/%D8%B4%D9%87%DB%8C%D8%AF%20%D8%B1%D8%B6%D8%A7%20%D8%B3%D9%84%DB%8C%D9%85%D8%A7%D9%86%DB%8C.jpg",
            "به‌دلیل وجود شهید هم‌نام در منابع استان دیگر، تطبیق هویت با پرونده مهاجران ضروری است؛ تا آن زمان به هیچ پرونده‌ای منتسب نمی‌شود. اجازه بازنشر نیز لازم است."
        ),
        ArchivePhoto(
            "گلزار شهدای شهر مهاجران",
            "https://veblogmajid.persiangig.com/image/%DA%AF%D9%84%D8%B2%D8%A7%D8%B1%20%D8%B4%D9%87%D8%AF%D8%A7%DB%8C%20%D8%B4%D9%87%D8%B1%20%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%863657.JPG",
            "تصویر مکان یادبود؛ منبع محلی، تاریخ ثبت و اجازه استفاده نیازمند بررسی"
        ),
        ArchivePhoto(
            "مزار شهید محسن خلجی",
            "https://veblogmajid.persiangig.com/image/%D9%85%D8%B2%D8%A7%D8%B1%20%D8%B4%D9%87%DB%8C%D8%AF%20%D9%85%D8%AD%D8%B3%D9%86%20%D8%AE%D9%84%D8%AC%DB%8C.JPG",
            "عنوان تصویر در آرشیو محلی؛ تطبیق مکان و اجازه بازنشر لازم است"
        )
    )

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("گالری تصاویر شهدای مهاجران", color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(
            "آرشیو تصویری محلی با ذکر منبع؛ تصاویر زیر از صفحه «نقطه وصل | شهدای مهاجران» شناسایی شده‌اند.",
            color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp,
            lineHeight = 21.sp, textAlign = TextAlign.End
        )
        Spacer(Modifier.height(12.dp))
        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = gold.copy(alpha = .14f))
        ) {
            Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment = Alignment.End) {
                Text("وضعیت حقوقی و پژوهشی تصاویر", color = navy, fontWeight = FontWeight.Bold)
                Text(
                    "این‌ها تصاویر آرشیویِ دارای عنوان و منبع هستند، نه عکس‌های تأییدشده برای انتشار نهایی. پیش از استفاده رسمی باید هویت، ارتباط محلی، مالک اثر و اجازه خانواده/صاحب اثر تأیید شود. تصاویر از سرور منبع بارگذاری می‌شوند و برای نمایش به اینترنت نیاز دارند.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp,
                    lineHeight = 19.sp, textAlign = TextAlign.End
                )
                TextButton(onClick = { uriHandler.openUri(archiveUrl) }) {
                    Text("مشاهده آرشیو اصلی و توضیحات منبع")
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        archivePhotos.forEach { photo ->
            Card(
                Modifier.fillMaxWidth().padding(bottom = 12.dp),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(10.dp), horizontalAlignment = Alignment.End) {
                    SubcomposeAsyncImage(
                        model = photo.url,
                        contentDescription = photo.title,
                        modifier = Modifier.fillMaxWidth().height(190.dp).clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop,
                        loading = {
                            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator(color = gold, modifier = Modifier.size(28.dp), strokeWidth = 2.dp)
                            }
                        },
                        error = {
                            Column(
                                Modifier.fillMaxSize().background(Color(0xFFF0E8D7)).padding(12.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Center
                            ) {
                                Icon(Icons.Default.BrokenImage, contentDescription = null, tint = Color(0xFF8A744B), modifier = Modifier.size(34.dp))
                                Spacer(Modifier.height(6.dp))
                                Text("تصویر از میزبان دریافت نشد", color = Color(0xFF66563A), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                Text("برای دیدن نسخه اصلی، پیوند منبع را باز کنید.", color = Color(0xFF66563A), fontSize = 9.sp)
                            }
                        }
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(photo.title, color = navy, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Text(photo.note, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 17.sp)
                    TextButton(onClick = { uriHandler.openUri(archiveUrl) }) {
                        Text("منبع تصویر و مشاهده نسخه اصلی")
                    }
                }
            }
        }
        OutlinedButton(onClick = onAddForReview, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.AddPhotoAlternate, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            Text("افزودن عکس‌های خانوادگی در صف بررسی")
        }
        SectionCard(
            "تکمیل آرشیو",
            "این آرشیو هنوز همه ۵۸ شهید را پوشش نمی‌دهد. برای افزودن عکس هر شهید، تصویر باید با نام و هویت تطبیق داده شود و اجازه انتشار آن ثبت گردد."
        )
    }
}

@Composable
private fun DocumentsPage(navy: Color, gold: Color) {
    LocalEvidenceQueuePage(
        title = "اسناد و یادمان‌ها",
        description = "وصیت‌نامه، خاطره مکتوب و سند تصویری را از گوشی انتخاب کنید. فایل‌ها فقط در این دستگاه باقی می‌مانند و هیچ‌کدام بدون بررسی منبع، هویت و اجازه انتشار عمومی نمی‌شوند.",
        preferenceName = "documents_local_queue",
        mimeTypes = arrayOf("application/pdf", "text/plain", "image/*"),
        navy = navy,
        gold = gold,
        emptyText = "هنوز سندی از گوشی به صف بررسی محلی افزوده نشده است."
    )
}

@Composable
private fun LocalEvidenceQueuePage(
    title: String,
    description: String,
    preferenceName: String,
    mimeTypes: Array<String>,
    navy: Color,
    gold: Color,
    emptyText: String
) {
    val context = LocalContext.current
    val prefs = remember(preferenceName) {
        context.getSharedPreferences(preferenceName, android.content.Context.MODE_PRIVATE)
    }
    var entriesJson by remember(preferenceName) {
        mutableStateOf(prefs.getString("entries", "[]") ?: "[]")
    }
    var message by remember { mutableStateOf("") }
    val entries = remember(entriesJson) {
        runCatching {
            val array = JSONArray(entriesJson)
            (0 until array.length()).mapNotNull { array.optJSONObject(it) }
        }.getOrDefault(emptyList())
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) {
            runCatching {
                val current = JSONArray(entriesJson)
                val known = (0 until current.length()).mapNotNull { current.optJSONObject(it)?.optString("uri") }.toSet()
                val next = JSONArray()
                for (index in 0 until current.length()) current.optJSONObject(index)?.let { next.put(it) }
                var added = 0
                var skippedLarge = 0
                var skippedPermission = 0
                uris.distinct().filter { it.toString() !in known }.forEach { uri ->
                    val metadata = runCatching {
                        context.contentResolver.query(
                            uri,
                            arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE),
                            null, null, null
                        )?.use { cursor ->
                            if (cursor.moveToFirst()) {
                                val nameIndex = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                                val sizeIndex = cursor.getColumnIndex(android.provider.OpenableColumns.SIZE)
                                val name = if (nameIndex >= 0) cursor.getString(nameIndex) else null
                                val size = if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) cursor.getLong(sizeIndex) else -1L
                                name to size
                            } else null
                        }
                    }.getOrNull()
                    val fileName = metadata?.first?.takeIf { it.isNotBlank() }
                        ?: uri.lastPathSegment?.substringAfterLast('/') ?: "فایل انتخاب‌شده"
                    val sizeBytes = metadata?.second ?: -1L
                    if (sizeBytes > 25L * 1024 * 1024) {
                        skippedLarge += 1
                        return@forEach
                    }
                    val permissionGranted = runCatching {
                        context.contentResolver.takePersistableUriPermission(
                            uri,
                            android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
                        )
                        true
                    }.getOrDefault(false)
                    if (!permissionGranted) {
                        skippedPermission += 1
                        return@forEach
                    }
                    next.put(
                        JSONObject()
                            .put("uri", uri.toString())
                            .put("displayName", fileName.take(180))
                            .put("sizeBytes", sizeBytes)
                            .put("mimeType", context.contentResolver.getType(uri) ?: "نامشخص")
                            .put("addedAt", System.currentTimeMillis())
                            .put("status", "نیازمند بررسی")
                    )
                    added += 1
                }
                val limited = JSONArray()
                val start = maxOf(0, next.length() - 50)
                for (index in start until next.length()) next.optJSONObject(index)?.let { limited.put(it) }
                val value = limited.toString()
                check(prefs.edit().putString("entries", value).commit())
                // Release persisted URI grants for entries dropped by the 50-file cap.
                for (index in 0 until start) {
                    val droppedUri = next.optJSONObject(index)?.optString("uri")?.takeIf { it.isNotBlank() } ?: continue
                    runCatching {
                        context.contentResolver.releasePersistableUriPermission(
                            Uri.parse(droppedUri), android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
                        )
                    }
                }
                entriesJson = value
                message = "$added فایل به فهرست محلی افزوده شد." +
                    (if (skippedLarge > 0) " $skippedLarge فایل به دلیل حجم بیش از ۲۵ مگابایت پذیرفته نشد." else "") +
                    (if (skippedPermission > 0) " دسترسی پایدار $skippedPermission فایل برقرار نشد؛ دوباره از حافظه دستگاه انتخاب کنید." else "") +
                    " هیچ فایلی ارسال یا منتشر نشده است."
            }.onFailure {
                message = "ذخیره فهرست فایل‌ها انجام نشد. دوباره تلاش کنید."
            }
        }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text(title, color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(description, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 21.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = { picker.launch(mimeTypes) },
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF142638))
        ) {
            Icon(Icons.Default.Add, contentDescription = null, tint = Color.White)
            Spacer(Modifier.width(6.dp))
            Text(if (preferenceName == "gallery_local_queue") "انتخاب تصویر از گوشی" else "انتخاب سند از گوشی", color = Color.White)
        }
        Text("تعداد فایل‌های ثبت‌شده: ${entries.size}", color = navy, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        if (entries.isEmpty()) {
            SectionCard("فهرست خالی است", emptyText)
        } else {
            entries.forEachIndexed { index, item ->
                Card(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconButton(onClick = {
                            runCatching {
                                val current = JSONArray(entriesJson)
                                val next = JSONArray()
                                for (i in 0 until current.length()) {
                                    val entry = current.optJSONObject(i) ?: continue
                                    if (i != index) next.put(entry) else {
                                        runCatching {
                                            context.contentResolver.releasePersistableUriPermission(
                                                Uri.parse(entry.optString("uri")),
                                                android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
                                            )
                                        }
                                    }
                                }
                                val value = next.toString()
                                check(prefs.edit().putString("entries", value).commit())
                                entriesJson = value
                                message = "فایل از فهرست محلی حذف شد."
                            }.onFailure { message = "حذف از فهرست انجام نشد." }
                        }) {
                            Icon(Icons.Default.DeleteOutline, contentDescription = "حذف از فهرست", tint = MaterialTheme.colorScheme.error)
                        }
                        Spacer(Modifier.weight(1f))
                        Column(horizontalAlignment = Alignment.End, modifier = Modifier.weight(1f)) {
                            Text(item.optString("displayName", "پرونده محلی ${index + 1}"), color = navy, fontWeight = FontWeight.SemiBold, fontSize = 11.sp, textAlign = TextAlign.End, maxLines = 2)
                            val sizeBytes = item.optLong("sizeBytes", -1L)
                            val sizeLabel = if (sizeBytes < 0) "حجم نامشخص" else if (sizeBytes < 1024 * 1024) "${sizeBytes / 1024} کیلوبایت" else "${sizeBytes / (1024 * 1024)} مگابایت"
                            Text("$sizeLabel • نیازمند بررسی مدیر", color = Color(0xFF9A7737), fontSize = 10.sp)
                        }
                        Spacer(Modifier.width(8.dp))
                        Icon(if (preferenceName == "gallery_local_queue") Icons.Default.Image else Icons.Default.Description, contentDescription = null, tint = gold)
                    }
                }
            }
        }
        if (message.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(message, color = navy, fontSize = 11.sp, textAlign = TextAlign.End)
        }
        Spacer(Modifier.height(8.dp))
        Text("نکته مهم: خود فایل‌ها به سرور ارسال نمی‌شوند و در نسخه فعلی داخل فایل پشتیبان رمزگذاری‌شده نیز کپی نمی‌شوند؛ فقط دسترسی محلی برنامه به آن‌ها ثبت می‌شود. انتقال به گوشی دیگر ممکن است نیازمند انتخاب دوباره فایل‌ها باشد. هیچ تصویر یا سندی با این کار تأییدشده محسوب نمی‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 19.sp, textAlign = TextAlign.End)
        Text("ملاک انتشار: ارتباط مستند با مهاجران، شناسایی صاحب اثر یا منبع، اجازه انتشار و تأیید مدیر.", color = gold, fontSize = 11.sp, lineHeight = 19.sp, textAlign = TextAlign.End)
    }
}

@Composable
private fun CommunityDraftPage(navy: Color, gold: Color) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("community_drafts_local", android.content.Context.MODE_PRIVATE) }
    var category by remember { mutableStateOf("خاطره و دل‌نوشته") }
    var author by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var source by remember { mutableStateOf("") }
    var permission by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    var savedDrafts by remember { mutableStateOf(prefs.getString("drafts", "[]") ?: "[]") }
    val categories = listOf("خاطره و دل‌نوشته", "اصلاح اطلاعات", "عکس و سند", "پیشنهاد")
    val parsedDrafts = remember(savedDrafts) {
        runCatching {
            val array = JSONArray(savedDrafts)
            (0 until array.length()).mapNotNull { array.optJSONObject(it) }
        }.getOrDefault(emptyList())
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("مشارکت مردمی", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("خاطره، سند یا اصلاح اطلاعات را آماده کنید؛ فعلاً فقط پیش‌نویس روی همین گوشی ذخیره می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 21.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(12.dp))
        Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
            Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
                Text("نوع مشارکت", color = navy, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Row(
                    Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    categories.forEach { item ->
                        FilterChip(
                            selected = category == item,
                            onClick = { category = item },
                            label = { Text(item, maxLines = 1) }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = author,
                    onValueChange = { author = it.take(80) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("نام شما یا عنوان راوی (اختیاری)") }
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = body,
                    onValueChange = { body = it.take(5000); feedback = "" },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 5,
                    maxLines = 10,
                    label = { Text("متن خاطره، توضیح اصلاح یا شرح مدرک") },
                    placeholder = { Text("نام شهید یا موضوع مرتبط با مهاجران را در صورت امکان بنویسید…") }
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = source,
                    onValueChange = { source = it.take(500) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                    label = { Text("منبع، تاریخ، نام صاحب اثر یا توضیح اجازه انتشار (اختیاری)") }
                )
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = permission, onCheckedChange = { permission = it })
                    Spacer(Modifier.width(6.dp))
                    Text("اجازه دارم این مطلب را برای بررسی مدیر ارائه کنم؛ انتشار عمومی فقط پس از تأیید جداگانه انجام شود.", color = MaterialTheme.colorScheme.onSurface, fontSize = 11.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f), textAlign = TextAlign.End)
                }
                Button(
                    onClick = {
                        if (body.isBlank()) {
                            feedback = "لطفاً متن یا توضیح مشارکت را وارد کنید."
                        } else {
                            runCatching {
                                val array = JSONArray(savedDrafts)
                                val item = JSONObject()
                                    .put("category", category)
                                    .put("author", author.trim())
                                    .put("body", body.trim())
                                    .put("source", source.trim())
                                    .put("permission", permission)
                                    .put("savedAt", System.currentTimeMillis())
                                    .put("status", "پیش‌نویس محلی")
                                val next = JSONArray().put(item)
                                for (index in 0 until minOf(array.length(), 19)) {
                                    array.optJSONObject(index)?.let { next.put(it) }
                                }
                                val json = next.toString()
                                check(prefs.edit().putString("drafts", json).commit()) { "ذخیره انجام نشد" }
                                savedDrafts = json
                                body = ""
                                source = ""
                                feedback = "پیش‌نویس روی همین دستگاه ذخیره شد؛ هنوز برای مدیر ارسال نشده است."
                            }.onFailure {
                                feedback = "ذخیره پیش‌نویس ناموفق بود. فضای دستگاه را بررسی کنید."
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF142638))
                ) { Text("ذخیره پیش‌نویس روی گوشی", color = Color.White) }
                if (feedback.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    Text(feedback, color = if (feedback.startsWith("پیش‌نویس")) Color(0xFF28734A) else MaterialTheme.colorScheme.error, fontSize = 11.sp, textAlign = TextAlign.End)
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Text("پیش‌نویس‌های ذخیره‌شده: ${parsedDrafts.size}", color = navy, fontSize = 16.sp, fontWeight = FontWeight.Bold)
        if (parsedDrafts.isEmpty()) {
            SectionCard("هنوز پیش‌نویسی ندارید", "پس از تکمیل فرم، متن شما در حافظه محلی همین گوشی نگهداری می‌شود.")
        } else {
            parsedDrafts.forEachIndexed { index, item ->
                val authorLabel = item.optString("author").takeIf { it.isNotBlank() } ?: "نام ثبت نشده"
                val permissionLabel = if (item.optBoolean("permission", false)) "اجازه ارائه برای بررسی ثبت شده" else "اجازه ارائه برای بررسی اعلام نشده"
                Card(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconButton(onClick = {
                            runCatching {
                                val current = JSONArray(savedDrafts)
                                val next = JSONArray()
                                for (i in 0 until current.length()) {
                                    if (i != index) current.optJSONObject(i)?.let { next.put(it) }
                                }
                                val json = next.toString()
                                check(prefs.edit().putString("drafts", json).commit())
                                savedDrafts = json
                                feedback = "پیش‌نویس حذف شد."
                            }.onFailure { feedback = "حذف پیش‌نویس انجام نشد." }
                        }) {
                            Icon(Icons.Default.DeleteOutline, contentDescription = "حذف پیش‌نویس", tint = MaterialTheme.colorScheme.error)
                        }
                        Spacer(Modifier.width(6.dp))
                        Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                            Text(item.optString("category", "مشارکت") + " • " + authorLabel, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 12.sp, textAlign = TextAlign.End)
                            Spacer(Modifier.height(5.dp))
                            val draftBody = item.optString("body", "")
                            Text(draftBody.take(320) + if (draftBody.length > 320) "…" else "", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 19.sp, textAlign = TextAlign.End)
                            Spacer(Modifier.height(5.dp))
                            Text("پیش‌نویس محلی — ارسال نشده", color = MaterialTheme.colorScheme.secondary, fontSize = 10.sp)
                            Text(permissionLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 9.sp)
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Text("حریم خصوصی و شفافیت: این فرم هیچ فایلی را به اینترنت یا مدیر ارسال نمی‌کند. پیش‌نویس‌ها فقط در حافظه برنامه روی همین دستگاه ذخیره می‌شوند. برای عکس و سند، فعلاً اصل فایل ضمیمه نمی‌شود. پیش از هر انتشار عمومی باید هویت، ارتباط با مهاجران، منبع و اجازه انتشار بررسی و تأیید مدیر ثبت شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 20.sp, textAlign = TextAlign.End)
    }
}

private data class ResearchSource(val title:String,val publisher:String,val date:String,val category:String,val url:String,val supports:String,val limitation:String,val verifiedLevel:String)

@Composable
private fun ResearchLibraryPage(navy: Color, gold: Color) {
    val uriHandler = LocalUriHandler.current
    var query by remember { mutableStateOf("") }
    var selectedCategory by remember { mutableStateOf("همه") }
    val sources = remember {
        listOf(
            ResearchSource("گزارش یادواره ۵۸ شهید شهر مهاجران","خبرگزاری تسنیم","۱۹ بهمن ۱۳۹۷","منبع محلی","https://www.tasnimnews.ir/fa/news/1397/11/19/1942736/","وجود فهرست ۵۸ نام در گزارش یادواره، معرفی دو شهید گمنام مدفون، سه خانواده دوشهیدی و چند دسته‌بندی محلی.","این گزارش به‌تنهایی زندگی‌نامه، تاریخ‌ها، محل تولد یا نسبت محلی تک‌تک افراد را اثبات نمی‌کند.","منبع پایه فهرست"),
            ResearchSource("گزارش یادواره و معرفی سه سردار شاخص مهاجران","خبرگزاری تسنیم","۷ اسفند ۱۳۹۶","منبع محلی","https://www.tasnimnews.ir/fa/news/1396/12/07/1667376/","گزارش پیشین درباره یادواره، فهرست اسامی و معرفی حسن صوفی، محمدتقی ترکمنی و محمد الوندی.","برای زندگی‌نامه مستقل هر شهید باید مدرک یا منبع اختصاصی بررسی شود.","منبع محلی تکمیلی"),
            ResearchSource("شهید صوفی مقبول اکثریت و الگوی رزمندگان بود","خبرگزاری تسنیم","۲۳ اسفند ۱۳۹۲","زندگی‌نامه","https://www.tasnimnews.ir/fa/news/1392/12/23/313173/","روایت زندگی و سوابق حسن صوفی بر پایه گزارش و گفت‌وگو با همرزم.","برای تعیین نوع پیوند خانوادگی یا سکونت او با شهر مهاجران، این متن به‌تنهایی کافی نیست.","منبع زندگی‌نامه‌ای؛ پیوند محلی نیازمند بررسی"),
            ResearchSource("روایت برادر شهید حسن صوفی درباره بازگشت پیکر","خبرگزاری تسنیم","۲۵ اسفند ۱۳۹۲","خانواده و خاطرات","https://www.tasnimnews.ir/fa/news/1392/12/25/314449/","روایت خانوادگی درباره مفقودالاثر بودن و بازگشت بخشی از پیکر شهید.","جزئیات روایت باید با اسناد خانواده و پرونده رسمی تطبیق داده شود.","روایت خانوادگی منتشرشده"),
            ResearchSource("یادداشت اینترنتی درباره قربانعلی عظیمی","وبلاگ حدیث بهشتیان","تاریخ و اعتبار نیازمند بازبینی","سرنخ پژوهشی","https://hadisbeheshtian.blogfa.com/post/106","سرنخی برای یافتن نام‌ها و مدارک احتمالی درباره قربانعلی عظیمی.","متن دارای ناسازگاری در محل تولد و جزئیات زندگی است؛ برای ثبت هیچ واقعیتی در پرونده شهید کافی نیست.","تأییدنشده؛ فقط سرنخ"),
            ResearchSource("آرشیو محلی تصاویر و اسناد شهدای مهاجران","وبلاگ نقطه وصل","آرشیو قدیمی؛ تاریخ مطالب متفاوت","آرشیو محلی","https://yaransaleh.blogfa.com/category/13","تصاویر و عناوین محلی از جمله علی‌اکبر زنجانی، محسن خلجی، رضا سلیمانی، وصیت‌نامه‌ای با عنوان نایب‌علی ترکمن و تصاویر گلزار شهدای مهاجران.","آرشیو قدیمی از شمارش‌های ۵۵ و ۵۷ شهید نیز استفاده کرده است؛ عنوان تصویر به‌تنهایی هویت، تعلق قطعی یا اجازه بازنشر را ثابت نمی‌کند.","منبع محلی؛ نیازمند تطبیق"),
            ResearchSource("آرشیو قدیمی «مختصری از شهدای مهاجران»","وبلاگ شهدای مهاجران","مطالب آرشیوی؛ تاریخ‌ها نیازمند بازبینی","آرشیو محلی","https://shohadayemohajeran.blogfa.com/category/3","سرنخ‌هایی برای تطبیق نام‌ها، خاطرات و تصاویر شهدای مهاجران؛ برای مقایسه با فهرست ۵۸ نفره و یافتن اطلاعات تکمیلی استفاده می‌شود.","عنوان قدیمی آرشیو از شمارش ۵۷ شهید یاد می‌کند؛ این اختلاف به‌تنهایی دلیل حذف یا اضافه‌کردن نام نیست. هر تصویر و زندگی‌نامه باید جداگانه با هویت شهید و خانواده تطبیق داده شود.","منبع تکمیلی؛ نیازمند بررسی"),
            ResearchSource("زندگی‌نامه روحانی شهید علی‌اکبر زنجانی","حدیث بهشتیان؛ شهدای روحانی همدان","تاریخ انتشار در صفحه مشخص نیست","زندگی‌نامه","https://hadisbeheshtian.blogfa.com/?p=6","نام پدر، تاریخ تولد و تاریخ شهادت را ثبت کرده و او را متولد مهاجران و شهید بوکان معرفی می‌کند.","تاریخ‌های این صفحه با روایت آرشیو محلی نقطه وصل اختلاف دارد؛ تاریخ قطعی تا تطبیق با سند خانواده یا بنیاد شهید تعیین نمی‌شود.","منبع تکمیلی؛ اختلاف ثبت‌شده"),
            ResearchSource("روایت تصویری قاسم عیوضی در کربلای ۵","خبرگزاری تسنیم","۳ مهر ۱۳۹۲","خاطرات و تصاویر","https://www.tasnimnews.ir/fa/news/1392/07/03/148089/","شرح عکس از انتقال جعفر لشکری مجروح به اورژانس توسط قاسم عیوضی و شهادت عیوضی بر اثر ترکش هنگام بازگشت؛ عکاس محمود بدرفر.","شرح عکس، زندگی‌نامه کامل یا تاریخ دقیق شهادت نیست؛ جزئیات تکمیلی نیازمند سند مستقل است.","روایت تصویری منتشرشده")
        )
    }
    val categories = listOf("همه","منبع محلی","زندگی‌نامه","خانواده و خاطرات","سرنخ پژوهشی","آرشیو محلی","خاطرات و تصاویر")
    val filtered = sources.filter { source ->
        (selectedCategory == "همه" || source.category == selectedCategory) &&
            (query.isBlank() || listOf(source.title,source.publisher,source.supports,source.limitation,source.verifiedLevel).any { it.contains(query.trim(),ignoreCase=true) })
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),horizontalAlignment=Alignment.End) {
        Text("کتابخانه و منابع پژوهش",color=navy,fontSize=22.sp,fontWeight=FontWeight.Bold)
        Text("منابع منتشرشده برای بررسی فهرست و پرونده‌ها؛ هر منبع فقط در محدوده محتوای خودش معتبر است.",color=MaterialTheme.colorScheme.onSurfaceVariant,fontSize=11.sp,lineHeight=19.sp,textAlign=TextAlign.End)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(value=query,onValueChange={query=it},modifier=Modifier.fillMaxWidth(),singleLine=true,label={Text("جست‌وجوی عنوان، ناشر یا موضوع")},trailingIcon={Icon(Icons.Default.Search,contentDescription=null)})
        Spacer(Modifier.height(8.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            categories.forEach { category ->
                FilterChip(
                    selected = selectedCategory == category,
                    onClick = { selectedCategory = category },
                    label = { Text(category, maxLines = 1) }
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Text("تعداد منابع نمایشی: ${filtered.size} از ${sources.size}",color=navy,fontSize=11.sp,fontWeight=FontWeight.Bold)
        if(filtered.isEmpty()) SectionCard("نتیجه‌ای پیدا نشد","عبارت جست‌وجو یا دسته‌بندی را تغییر دهید.")
        else filtered.forEach { source ->
            Card(Modifier.fillMaxWidth().padding(vertical=5.dp),shape=RoundedCornerShape(17.dp),colors=CardDefaults.cardColors(containerColor=MaterialTheme.colorScheme.surface)) {
                Column(Modifier.fillMaxWidth().padding(13.dp),horizontalAlignment=Alignment.End) {
                    Text(source.title,color=navy,fontWeight=FontWeight.Bold,fontSize=14.sp,textAlign=TextAlign.End)
                    Text("${source.publisher} • ${source.date}",color=MaterialTheme.colorScheme.onSurfaceVariant,fontSize=10.sp)
                    Spacer(Modifier.height(5.dp))
                    Text(source.verifiedLevel,color=gold,fontSize=10.sp,fontWeight=FontWeight.Bold)
                    Text("چه چیزی را پشتیبانی می‌کند؟",color=navy,fontSize=11.sp,fontWeight=FontWeight.SemiBold)
                    Text(source.supports,color=MaterialTheme.colorScheme.onSurface,fontSize=11.sp,lineHeight=18.sp,textAlign=TextAlign.End)
                    Spacer(Modifier.height(4.dp))
                    Text("محدودیت منبع",color=Color(0xFF9A5A36),fontSize=11.sp,fontWeight=FontWeight.SemiBold)
                    Text(source.limitation,color=MaterialTheme.colorScheme.onSurfaceVariant,fontSize=10.sp,lineHeight=18.sp,textAlign=TextAlign.End)
                    Spacer(Modifier.height(5.dp))
                    Text("بازکردن منبع ↗",color=MaterialTheme.colorScheme.primary,fontSize=11.sp,modifier=Modifier.clickable { runCatching { uriHandler.openUri(source.url) } })
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Text("اصل پژوهش: سرنخ اینترنتی، خبر یادواره و روایت خانوادگی جای سند رسمی را نمی‌گیرند. اطلاعات دارای اختلاف تا زمان بررسی با برچسب نیازمند بررسی باقی می‌مانند.",color=MaterialTheme.colorScheme.onSurfaceVariant,fontSize=10.sp,lineHeight=19.sp,textAlign=TextAlign.End)
    }
}

@Composable
private fun CollectionHubPage(title: String, intro: String, sections: List<Pair<String, String>>, navy: Color, gold: Color) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text(title, color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.End)
        Spacer(Modifier.height(8.dp))
        Text(intro, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, lineHeight = 23.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(12.dp))
        sections.forEach { (heading, body) -> SectionCard(heading, body) }
        Spacer(Modifier.height(8.dp))
        Text("وضعیت: نسخه اولیه؛ تکمیل محتوا پس از دریافت و بررسی اطلاعات", color = gold, fontSize = 11.sp, textAlign = TextAlign.End)
    }
}

@Composable
private fun HelpPrivacyPage(navy: Color, gold: Color) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("راهنما و حریم خصوصی", color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text("راهنمای شفاف استفاده از یادمان دیجیتال شهدای مهاجران", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        Spacer(Modifier.height(12.dp))
        SectionCard("۱. جست‌وجو و مشاهده پرونده‌ها", "از بخش شهدا نام یا شناسه را جست‌وجو کنید. برچسب‌ها برای محدودکردن فهرست به سرداران شاخص، جاویدالاثرها، طلبه‌های شهید و خانواده‌های دو شهید هستند.")
        SectionCard("۲. اعتبار اطلاعات", "فهرست اولیه بر پایه گزارش یادواره تنظیم شده است. هر زندگی‌نامه، تاریخ، تصویر یا نسبت خانوادگی باید جداگانه با منبع معتبر تطبیق شود. موارد ناقص یا اختلافی قطعی معرفی نمی‌شوند.")
        SectionCard("۳. تصاویر و اسناد", "فقط تصاویر و اسنادی منتشر می‌شوند که ارتباط آن‌ها با مهاجران و صاحب اثرشان احراز شده باشد و اجازه لازم برای انتشار وجود داشته باشد. تصویر ناشناس یا ساخته‌شده با هوش مصنوعی به‌عنوان عکس واقعی شهید استفاده نمی‌شود.")
        SectionCard("۴. مشارکت و انتشار", "فرم مشارکت در این نسخه فقط پیش‌نویس متن را روی همین گوشی ذخیره می‌کند؛ تصاویر و اسناد انتخابی نیز فقط در صف محلی ثبت می‌شوند. ارسال آنلاین فعال نیست و هیچ موردی بدون بررسی و تأیید مدیر عمومی نمی‌شود.")
        SectionCard("۵. حریم خصوصی", "نسخه فعلی ترجیحات برنامه را روی همین دستگاه ذخیره می‌کند. حساب کاربری، ارسال اطلاعات به سرور، همگام‌سازی ابری و پشتیبان‌گیری آنلاین هنوز راه‌اندازی نشده‌اند. اطلاعات خصوصی خانواده‌ها نباید بدون رضایت منتشر شود.")
        SectionCard("۶. اعلان‌ها و دانلود", "گزینه‌های اعلان در تنظیمات فعلاً ترجیح شما را ذخیره می‌کنند و ارسال زمان‌بندی‌شده فعال نیست. اجازه اینترنت موبایل نیز فقط ترجیح دانلود آینده را مشخص می‌کند.")
        SectionCard("۷. اصلاح خطا و ارتباط", "اگر نام، تصویر یا سندی نیازمند اصلاح است، لطفاً مدرک و توضیح را برای تیم پروژه آماده کنید. راه ارتباطی رسمی هنوز در نسخه برنامه ثبت نشده و به‌محض تأیید، همین بخش به‌روزرسانی می‌شود.")
        SectionCard("۸. وضعیت نسخه", "این نسخه، نسخه پایه و آفلاین پروژه است. بخش‌هایی که هنوز به سرور یا منبع کامل متصل نشده‌اند، عمداً به‌عنوان قابلیت فعال معرفی نمی‌شوند.")
        Spacer(Modifier.height(8.dp))
        Text("آخرین بازبینی متن راهنما: ۱۴ دسامبر ۲۰۲۶", color = gold, fontSize = 10.sp)
    }
}

@Composable
private fun PlacesMemorialsPage(navy: Color, gold: Color) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("یادمان‌ها و مکان‌های مرتبط", color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text("ثبت مکان‌ها فقط پس از احراز نشانی و ارتباط آن‌ها با شهدای مهاجران انجام می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(12.dp))
        SectionCard("یادمان شهدای گمنام", "گزارش یادواره از دو شهید گمنام مدفون در مهاجران خبر می‌دهد. نام رسمی یادمان، نشانی دقیق، تصاویر و اطلاعات مراسم باید با مسئولان یادمان تطبیق داده شود.")
        SectionCard("گلزار و محل دفن شهدا", "فهرست محل دفن هر شهید هنوز به‌صورت مستند گردآوری نشده است. هیچ نشانی یا نقطه‌ای بدون تأیید خانواده یا مرجع مسئول روی نقشه ثبت نخواهد شد.")
        SectionCard("مکان‌های مرتبط با زندگی شهدا", "خانه، مدرسه، محل کار، مسجد یا محل فعالیت فقط در صورت وجود سند و با رعایت حریم خصوصی خانواده‌ها معرفی می‌شود. نشانی منزل خصوصی بدون رضایت منتشر نمی‌شود.")
        SectionCard("نقشه و مسیر دسترسی", "نقشه تعاملی و مسیر‌یابی در این نسخه فعال نیست. پس از تأیید مختصات و نام مکان‌ها، امکان مشاهده نقشه و دریافت مسیر اضافه خواهد شد.")
        SectionCard("ثبت و اصلاح اطلاعات مکانی", "برای هر مکان باید نام رسمی، نوع مکان، نشانی یا مختصات، منبع تأیید، تاریخ بازبینی و اجازه انتشار مشخص باشد. اطلاعات اختلافی با برچسب «نیازمند بررسی» نگهداری می‌شوند.")
        Spacer(Modifier.height(8.dp))
        Text("وضعیت: ساختار صفحه آماده است؛ داده‌های مکانی در انتظار گردآوری و تأیید محلی هستند.", color = gold, fontSize = 11.sp, textAlign = TextAlign.End)
    }
}

@Composable
private fun AboutPage(navy: Color, gold: Color) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp), horizontalAlignment = Alignment.End) {
        Text("درباره یادمان شهدای مهاجران", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(12.dp))
        SectionCard("هدف", "حفظ و ارائه مستند زندگی، خاطرات و اسناد شهدای مرتبط با مهاجران همدان.")
        SectionCard("روش اعتبارسنجی", "اطلاعات اختلافی بدون سند قطعی نمی‌شوند؛ منبع و میزان اطمینان هر مدرک ثبت خواهد شد.")
        SectionCard("سیاست تصاویر", "فقط عکس‌های مختص مهاجران و شهدای مرتبط با مهاجران. تصاویر نامشخص تا زمان شناسایی منتشر نمی‌شوند.")
        Text("نسخه اولیه؛ محتوا به‌تدریج با اسناد معتبر تکمیل می‌شود.", color = gold, fontSize = 12.sp)
    }
}
