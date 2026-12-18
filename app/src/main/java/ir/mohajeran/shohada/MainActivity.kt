package ir.mohajeran.shohada

import android.os.Bundle
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.text.input.PasswordVisualTransformation
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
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
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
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
import coil.request.ImageRequest
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch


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
internal val memorialBackupPreferenceFiles = listOf(
    "martyr_favorites",
    "quran_khatm_local",
    "memorial_settings",
    "community_drafts_local",
    "prayer_times_settings"
)

private object MemorialBackup {
    private const val MAGIC = "SHOHADA1"
    private const val ITERATIONS = 310_000
    private const val KEY_BITS = 256
    private const val MAX_BACKUP_BYTES = 10 * 1024 * 1024
    private val preferenceFiles = memorialBackupPreferenceFiles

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

internal data class Martyr(val id: String, val name: String, val tags: List<String> = emptyList())

internal val martyrNames = listOf(
"سید جواد موسوی","علی‌اکبر زنجانی","حسن صوفی","محمدتقی ترکمنی","محمد الوندی",
"قربانعلی عظیمی","غلامعلی سلیمانی","کمندعلی سلیمانی","حسین براتی","نصرت‌الله حسنی",
"نباتعلی مولایی","جعفر حیدری","بیرامعلی حیدری","محسن خلجی","پرویز الهی",
"احمد رشیدی","احمد میرزایی","غدیر جمشیدی","غلام سلیمانی","قندعلی خلج",
"قاسم عیوضی","علیرضا باقری","حسن سلیمانی","یدالله زارعی","رمضان بهرامی",
"رمضان نجاری","صفر سلطانی","فرضعلی زارعی","فضلعلی نجاری","رضا سلیمانی",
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
    // Premium Iranian memorial palette: deep jade, antique gold and warm ivory.
    // Blush and lilac remain subtle accents inside selected editorial sections.
    val navy = if (darkMode) Color(0xFFE5D0A0) else Color(0xFF174735)
    val gold = Color(0xFFC6A45B)
    val cream = if (darkMode) Color(0xFF111C17) else Color(0xFFF5F1E7)
    val surface = if (darkMode) Color(0xFF1D2B24) else Color(0xFFFFFDF7)
    val pages = listOf("خانه", "شهدا", "ختم قرآن", "گالری", "درباره")
    val icons = listOf(Icons.Default.Home, Icons.Default.Groups, Icons.Default.MenuBook, Icons.Default.PhotoLibrary, Icons.Default.Info)

    val baseDensity = LocalDensity.current
    CompositionLocalProvider(LocalDensity provides androidx.compose.ui.unit.Density(baseDensity.density, baseDensity.fontScale * fontScale)) {
    MaterialTheme(
        colorScheme = if (darkMode) darkColorScheme(
            primary = navy, onPrimary = Color(0xFF14251C), secondary = gold,
            onSecondary = Color(0xFF14251C), tertiary = Color(0xFFD58D9C),
            onTertiary = Color(0xFF25151B), background = cream, surface = surface,
            onSurface = Color(0xFFF4F0E6), surfaceVariant = Color(0xFF293A30),
            onSurfaceVariant = Color(0xFFC9D2C9), outline = Color(0xFF596B5F)
        ) else lightColorScheme(
            primary = navy, onPrimary = Color.White, secondary = gold,
            onSecondary = Color(0xFF14251C), tertiary = Color(0xFFB66C7B),
            onTertiary = Color.White, background = cream, surface = surface,
            onSurface = Color(0xFF26362D), surfaceVariant = Color(0xFFECE8DA),
            onSurfaceVariant = Color(0xFF66736A), outline = Color(0xFFD8CFB9)
        ),
        shapes = Shapes(
            small = RoundedCornerShape(12.dp),
            medium = RoundedCornerShape(18.dp),
            large = RoundedCornerShape(24.dp)
        )
    ) {
        if (selected != null) {
            Column(Modifier.fillMaxSize().background(cream).verticalScroll(rememberScrollState()).padding(20.dp), horizontalAlignment = Alignment.End) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { returnHome() }) {
                        Icon(Icons.Default.Home, contentDescription = "خانه")
                        Text("خانه")
                    }
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = { selected = null }) {
                        Text("بازگشت به فهرست")
                        Icon(Icons.Default.ArrowForward, contentDescription = "بازگشت")
                    }
                }
                Spacer(Modifier.height(20.dp))
                Card(
                    Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
                    elevation = CardDefaults.cardElevation(defaultElevation = 8.dp)
                ) {
                    Box(Modifier.fillMaxWidth().background(
                        Brush.horizontalGradient(listOf(Color(0xFF0D3025), Color(0xFF1D6045), Color(0xFF9A7737)))
                    )) {
                        Icon(Icons.Default.LocalFlorist, contentDescription = null,
                            tint = Color.White.copy(alpha = .10f), modifier = Modifier.align(Alignment.BottomStart).size(112.dp))
                        Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.End) {
                            Surface(color = Color(0xFFC6A45B).copy(alpha = .18f), shape = RoundedCornerShape(50)) {
                                Text("پرونده یادبود", color = Color(0xFFFFE3A0), fontSize = 10.sp,
                                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 5.dp))
                            }
                            Spacer(Modifier.height(10.dp))
                            Icon(Icons.Default.MilitaryTech, contentDescription = null,
                                tint = Color(0xFFFFE3A0), modifier = Modifier.size(34.dp))
                            Spacer(Modifier.height(7.dp))
                            Text(selected!!.name, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold, color = Color.White)
                            Text(selected!!.id, color = Color(0xFFFFE3A0), fontSize = 12.sp)
                            Text("یاد و نامش گرامی", color = Color.White.copy(alpha = .88f), fontSize = 11.sp)
                            Spacer(Modifier.height(9.dp))
                            Box(Modifier.width(90.dp).height(2.dp).background(Color(0xFFE2C17A)))
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Card(
                    modifier = Modifier.fillMaxWidth().height(230.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Column(
                        modifier = Modifier.fillMaxSize().padding(16.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Text("🌷", fontSize = 92.sp, lineHeight = 104.sp)
                        Spacer(Modifier.height(8.dp))
                        Text("یاد و نام شهید گرامی",
                            fontSize = 15.sp, fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface)
                    }
                }
                OutlinedButton(onClick = { toggleFavorite(selected!!.id) }, modifier = Modifier.fillMaxWidth()) {
                    Icon(if (selected!!.id in favoriteIds) Icons.Default.Star else Icons.Default.StarBorder, contentDescription = null, tint = gold)
                    Spacer(Modifier.width(8.dp))
                    Text(if (selected!!.id in favoriteIds) "حذف از علاقه‌مندی‌ها" else "افزودن به علاقه‌مندی‌ها")
                }
                selected!!.tags.forEach { Text(it, color = navy, fontSize = 12.sp) }
                val info = martyrInformation(selected!!)
                val submittedDocuments = martyrSubmittedDocuments(selected!!)
                OutlinedButton(
                    onClick = {
                        val shareText = buildString {
                            append("یادمان شهدای مهاجران همدان\n")
                            append("پرونده: ${selected!!.name} (${selected!!.id})\n\n")
                            append("زندگی‌نامه و اطلاعات:\n$info\n\n")
                            if (submittedDocuments.isNotBlank()) append("زندگی‌نامه و اسناد ارسالی:\n$submittedDocuments\n\n")
                            append("سخن رهبر انقلاب درباره شهدا:\n${martyrLeaderQuote(selected!!)}\n\n")
                            append("یادداشت یادبود:\n${martyrMemorialNote(selected!!)}")
                        }
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, shareText)
                        }
                        context.startActivity(Intent.createChooser(sendIntent, "اشتراک‌گذاری پرونده شهید"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Share, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("اشتراک‌گذاری متن پرونده")
                }
                SectionCard(
                    "یادداشت درباره اعتبار اطلاعات",
                    "این پرونده بر پایه فهرست یادواره و مطالب گردآوری‌شده تنظیم شده است. جزئیات فردی مانند تاریخ‌ها، محل شهادت، یگان خدمتی و خاطرات باید با اسناد خانواده، بنیاد شهید یا منابع معتبر تطبیق داده شوند. هرجا سند کافی در دسترس نبوده، از حدس‌زدن و ساختن جزئیات خودداری شده است."
                )
                OutlinedButton(
                    onClick = {
                        val navidUrl = if (selected!!.name == "احمد رشیدی") {
                            "https://hamedan.navideshahed.com/fa/news/528198/"
                        } else {
                            val query = Uri.encode("site:hamedan.navideshahed.com \"${selected!!.name}\"")
                            "https://www.google.com/search?q=$query"
                        }
                        runCatching {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(navidUrl)))
                        }.onFailure {
                            android.widget.Toast.makeText(context, "مرورگر برای بازکردن پیوند در دسترس نیست.", android.widget.Toast.LENGTH_LONG).show()
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        if (selected!!.name == "احمد رشیدی") "بازکردن پرونده در نوید شاهد همدان ↗"
                        else "جست‌وجوی نام در نوید شاهد همدان ↗",
                        fontWeight = FontWeight.SemiBold
                    )
                }
                if (selected!!.name != "احمد رشیدی") {
                    Text(
                        "نتایج فقط از دامنه نوید شاهد جستجو می‌شوند؛ پیش از استناد، نام و مشخصات فردی را با پرونده شهید تطبیق دهید.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 10.sp,
                        lineHeight = 16.sp,
                        textAlign = TextAlign.End
                    )
                }
                SectionCard("زندگی‌نامه و اطلاعات شهید", info)
                if (submittedDocuments.isNotBlank()) {
                    SectionCard("زندگی‌نامه و اسناد ارسالی", submittedDocuments)
                }
                SectionCard("سخن رهبر انقلاب درباره شهدا", martyrLeaderQuote(selected!!))
                SectionCard("یادداشت یادبود؛ متن فرهنگی", martyrMemorialNote(selected!!))
                martyrNameDisambiguation(selected!!.name).takeIf { it.isNotBlank() }?.let {
                    SectionCard("دقت در تشابه نام‌ها", it)
                }
                Text(
                    "آرشیو زندگی‌نامه‌ها ↗",
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 11.sp,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://yaransaleh.blogfa.com/category/13")
                    }
                )
                Text(
                    "آرشیو تصاویر ↗",
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 11.sp,
                    modifier = Modifier.fillMaxWidth().clickable {
                        uriHandler.openUri("https://yaransaleh.blogfa.com/post/18")
                    }
                )
                Spacer(Modifier.height(18.dp))
            }
        } else {
            Scaffold(
                containerColor = cream,
                bottomBar = {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface, tonalElevation = 8.dp) {
                        pages.forEachIndexed { index, label ->
                            NavigationBarItem(
                                selected = page == label,
                                onClick = { pageStack.clear(); pageStack.add(label); query = ""; selected = null },
                                icon = { Icon(icons[index], contentDescription = label, modifier = Modifier.size(23.dp)) },
                                label = { Text(label, fontSize = 10.sp, maxLines = 1, fontWeight = if (page == label) FontWeight.Bold else FontWeight.Normal) },
                                colors = NavigationBarItemDefaults.colors(selectedIconColor = MaterialTheme.colorScheme.primary, selectedTextColor = MaterialTheme.colorScheme.primary, indicatorColor = Color(0xFFC6A45B).copy(alpha = .32f), unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant, unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant)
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
                        "کلام عرفانی روز" -> MysticalSayingPage(navy, gold)
                        "تقویم" -> OccasionsCalendarPage(navy, gold)
                        "تنظیمات" -> SettingsPage(navy, gold, darkMode, { value -> darkMode = value; settingsPrefs.edit().putBoolean("dark_mode_preference", value).apply() }, fontScale, { value -> fontScale = value; settingsPrefs.edit().putFloat("font_scale", value).apply() }, persianDigits, { value -> persianDigits = value; settingsPrefs.edit().putBoolean("persian_digits", value).apply() })
                        "تاریخچه دفاع مقدس" -> WarHistoryPage(navy, gold)
                        "گالری" -> GalleryPage(navy, gold)
                        "مناطق عملیاتی" -> CollectionHubPage("مناطق عملیاتی", "این بخش به‌تدریج با تطبیق پرونده شهدا و منابع تاریخی تکمیل می‌شود.", listOf("مناطق ذکرشده در منابع" to "نام منطقه فقط زمانی به پرونده شهید پیوند می‌خورد که منبع معتبر آن را تأیید کند.", "نقشه جغرافیایی" to "نقشه تعاملی پس از گردآوری و بازبینی داده‌های مکانی افزوده می‌شود.", "گاه‌شمار عملیات‌ها" to "گاه‌شمار موجود در بخش تاریخچه دفاع مقدس قابل مشاهده است."), navy, gold)
                        "شهدای گمنام" -> CollectionHubPage("شهدای گمنام مدفون در مهاجران", "گزارش یادواره از وجود دو شهید گمنام مدفون در مهاجران خبر می‌دهد. این بخش جدا از فهرست ۵۸ شهید نام‌دار نگهداری می‌شود.", listOf("اطلاعات یادمان" to "تعداد اعلام‌شده در گزارش محلی: دو شهید گمنام.", "مشخصات و تصاویر" to "هرگونه مشخصات، تصویر یا جزئیات تدفین فقط پس از تأیید مسئولان یادمان و سند معتبر افزوده می‌شود."), navy, gold)
                        "کتابخانه و منابع" -> ResearchLibraryPage(navy, gold)
                        "ارسال اطلاعات به مدیر" -> CommunityDraftPage(navy, gold)
                        "راهنما و حریم خصوصی" -> HelpPrivacyPage(navy, gold)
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
    Column(
        Modifier.fillMaxWidth().background(
            Brush.verticalGradient(listOf(Color(0xFF0C3024), Color(0xFF15523B), Color(0xFF1D4032)))
        ).padding(horizontal = 16.dp, vertical = 11.dp),
        horizontalAlignment = Alignment.End
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                Text("گنجینه ملی ایثار و مقاومت", color = Color(0xFFE8CF91), fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                Text("یادمان شهدای مهاجران", color = Color.White, fontSize = 21.sp, fontWeight = FontWeight.ExtraBold)
            }
            Surface(
                modifier = Modifier.size(52.dp),
                shape = CircleShape,
                color = Color(0xFFC6A45B).copy(alpha = .16f),
                border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFC6A45B).copy(alpha = .55f))
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(Icons.Default.MilitaryTech, contentDescription = "نشان یادمان",
                        tint = Color(0xFFE8D19A), modifier = Modifier.size(29.dp))
                }
            }
            if (showNavigation) {
                Spacer(Modifier.width(8.dp))
                IconButton(onClick = onBack) {
                    Icon(Icons.Default.ArrowBack, contentDescription = "بازگشت به صفحه قبل",
                        tint = Color(0xFFE8D19A), modifier = Modifier.size(22.dp))
                }
                IconButton(onClick = onHome) {
                    Icon(Icons.Default.Home, contentDescription = "بازگشت به خانه",
                        tint = Color.White, modifier = Modifier.size(22.dp))
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Box(Modifier.fillMaxWidth().height(1.dp).background(
            Brush.horizontalGradient(listOf(Color.Transparent, Color(0xFFC6A45B), Color.Transparent))
        ))
        Spacer(Modifier.height(6.dp))
        Text("همدان  •  گنجینه‌ای برای نسل‌های آینده", color = Color(0xFFE5DFD2), fontSize = 10.sp)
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
        shape = RoundedCornerShape(26.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF103A2D)),
        elevation = CardDefaults.cardElevation(defaultElevation = 9.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFE0C27B).copy(alpha = .55f))
    ) {
        Box(
            Modifier.fillMaxWidth().height(184.dp).background(
                Brush.horizontalGradient(listOf(Color(0xFF0B3024), Color(0xFF176044), Color(0xFF9A7737)))
            )
        ) {
            Icon(Icons.Default.Forest, contentDescription = null, tint = Color.White.copy(alpha = .12f), modifier = Modifier.align(Alignment.BottomStart).size(150.dp))
            Icon(Icons.Default.LocalFlorist, contentDescription = null, tint = Color(0xFFFFE2A0).copy(alpha = .34f), modifier = Modifier.align(Alignment.BottomEnd).size(112.dp))
            Icon(Icons.Default.MilitaryTech, contentDescription = null, tint = Color(0xFFFFE2A0), modifier = Modifier.align(Alignment.CenterStart).padding(start = 24.dp).size(54.dp))
            Row(Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(4.dp)) {
                Box(Modifier.weight(1f).fillMaxHeight().background(Color(0xFF23965A)))
                Box(Modifier.weight(1f).fillMaxHeight().background(Color(0xFFF5F1E8)))
                Box(Modifier.weight(1f).fillMaxHeight().background(Color(0xFFD64B45)))
            }
            Column(Modifier.align(Alignment.CenterEnd).padding(horizontal = 18.dp), horizontalAlignment = Alignment.End) {
                Text("به نام ایران، به یاد ایثار", color = Color(0xFFFFE2A0), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                Text("یادمان شهدای مهاجران", color = Color.White, fontSize = 21.sp, fontWeight = FontWeight.ExtraBold)
                Text("۵۸ ستاره؛ یک تاریخ پرافتخار", color = Color.White.copy(alpha = .94f), fontSize = 11.sp)
                Spacer(Modifier.height(7.dp))
                Box(Modifier.width(118.dp).height(2.dp).background(Brush.horizontalGradient(listOf(Color.Transparent, Color(0xFFFFD98A)))))
            }
        }
    }
}

private data class PrayerCity(val name: String, val latitude: Double, val longitude: Double)
private val prayerCities = listOf(
    PrayerCity("مهاجران (همدان)", 35.07649, 48.61612),
    PrayerCity("همدان", 34.7918, 48.5261), PrayerCity("تهران", 35.6892, 51.3890),
    PrayerCity("قم", 34.6416, 50.8746), PrayerCity("اراک", 34.0917, 49.6892),
    PrayerCity("کرمانشاه", 34.3142, 47.0650), PrayerCity("سنندج", 35.3219, 46.9862),
    PrayerCity("تبریز", 38.0962, 46.2738), PrayerCity("ارومیه", 37.5527, 45.0761),
    PrayerCity("رشت", 37.2808, 49.5832), PrayerCity("اصفهان", 32.6546, 51.6680),
    PrayerCity("شیراز", 29.5918, 52.5837), PrayerCity("مشهد", 36.2972, 59.6067),
    PrayerCity("اهواز", 31.3183, 48.6706), PrayerCity("یزد", 31.8974, 54.3569),
    PrayerCity("کرج", 35.8400, 50.9391), PrayerCity("زنجان", 36.6736, 48.4787),
    PrayerCity("قزوین", 36.2688, 50.0041), PrayerCity("بندرعباس", 27.1832, 56.2666),
    PrayerCity("بوشهر", 28.9234, 50.8203), PrayerCity("زاهدان", 29.4963, 60.8629),
    PrayerCity("اردبیل", 38.2498, 48.2933), PrayerCity("گرگان", 36.8427, 54.4439),
    PrayerCity("ساری", 36.5633, 53.0601), PrayerCity("خرم‌آباد", 33.4878, 48.3558),
    PrayerCity("ایلام", 33.6374, 46.4227), PrayerCity("یاسوج", 30.6682, 51.5879),
    PrayerCity("شهرکرد", 32.3256, 50.8644), PrayerCity("بیرجند", 32.8663, 59.2211),
    PrayerCity("کاشان", 33.9850, 51.4100)
)
private data class PrayerTimeEntry(val label: String, val key: String, val time: String)

private suspend fun loadPrayerTimes(city: PrayerCity): List<PrayerTimeEntry> =
    withContext(Dispatchers.IO) {
        val date = SimpleDateFormat("dd-MM-yyyy", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("Asia/Tehran")
        }.format(Date())
        val address = "https://api.aladhan.com/v1/timings/" + date +
            "?latitude=" + city.latitude + "&longitude=" + city.longitude + "&method=7"
        val connection = (URL(address).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 12000
            readTimeout = 12000
            setRequestProperty("Accept", "application/json")
        }
        try {
            val statusCode = connection.responseCode
            if (statusCode !in 200..299) {
                throw java.io.IOException("Prayer-time service returned HTTP $statusCode")
            }
            val response = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val root = JSONObject(response)
            if (root.optInt("code", 0) != 200) {
                throw java.io.IOException("Prayer-time service returned an invalid response")
            }
            val timings = root.getJSONObject("data").getJSONObject("timings")
            val entries = listOf(
                "اذان صبح" to "Fajr", "طلوع آفتاب" to "Sunrise",
                "اذان ظهر" to "Dhuhr", "غروب آفتاب" to "Sunset",
                "اذان مغرب" to "Maghrib", "اذان عشا" to "Isha"
            ).map { (label, key) ->
                PrayerTimeEntry(label, key, timings.optString(key, "").substringBefore(" ").trim())
            }
            val validTime = Regex("(?:[01]\\d|2[0-3]):[0-5]\\d")
            if (entries.any { !validTime.matches(it.time) }) {
                throw java.io.IOException("Prayer-time response contains missing or invalid times")
            }
            entries
        } finally {
            connection.disconnect()
        }
    }

@Composable
private fun PrayerTimesBar(navy: Color, gold: Color) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("prayer_times_settings", android.content.Context.MODE_PRIVATE) }
    var selectedCityName by remember { mutableStateOf(prefs.getString("city", "مهاجران (همدان)") ?: "مهاجران (همدان)") }
    val city = prayerCities.firstOrNull { it.name == selectedCityName } ?: prayerCities.first()
    var menuExpanded by remember { mutableStateOf(false) }
    var prayerTimes by remember { mutableStateOf<List<PrayerTimeEntry>>(emptyList()) }
    var loading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf("") }
    var cachedTimesAreToday by remember { mutableStateOf(false) }
    var refreshKey by remember { mutableIntStateOf(0) }
    var clockTick by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(selectedCityName, refreshKey) {
        loading = true
        error = false
        errorMessage = ""
        // Clear the previous city's schedule before loading this city's cache.
        // Otherwise a city without a saved cache could briefly show the old city's times.
        prayerTimes = emptyList()
        // Cache-first: show the last saved schedule immediately, even before the
        // network request completes. This avoids an empty prayer panel on slow networks.
        val cachedText = prefs.getString("times_${city.name}", null)
        val today = SimpleDateFormat("dd-MM-yyyy", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("Asia/Tehran")
        }.format(Date())
        cachedTimesAreToday = prefs.getString("times_date_${city.name}", null) == today
        if (!cachedText.isNullOrBlank()) {
            runCatching {
                val cached = org.json.JSONArray(cachedText)
                (0 until cached.length()).mapNotNull { index ->
                    val item = cached.optJSONObject(index) ?: return@mapNotNull null
                    val key = item.optString("key")
                    if (key == "Asr") return@mapNotNull null
                    val time = item.optString("time", "")
                    if (!time.matches(Regex("(?:[01]\\d|2[0-3]):[0-5]\\d"))) return@mapNotNull null
                    PrayerTimeEntry(item.optString("label"), key, time)
                }.takeIf { it.size == 6 }
            }.getOrNull()?.let { prayerTimes = it }
        }
        try {
            val freshTimes = loadPrayerTimes(city)
            prayerTimes = freshTimes
            cachedTimesAreToday = true
            val cached = org.json.JSONArray().apply {
                freshTimes.forEach { entry ->
                    put(org.json.JSONObject().apply {
                        put("label", entry.label)
                        put("key", entry.key)
                        put("time", entry.time)
                    })
                }
            }
            prefs.edit()
                .putString("times_${city.name}", cached.toString())
                .putString("times_date_${city.name}", today)
                .apply()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            error = true
            errorMessage = when (failure) {
                is java.net.UnknownHostException -> "اتصال به سرویس اوقات شرعی برقرار نشد؛ اینترنت یا دسترسی سرویس را بررسی کنید."
                is java.net.SocketTimeoutException -> "پاسخ سرویس اوقات شرعی دیر رسید؛ دوباره تلاش کنید."
                else -> "دریافت آنلاین زمان‌ها ناموفق بود؛ آخرین اطلاعات ذخیره‌شده نمایش داده می‌شود."
            }
        } finally {
            loading = false
        }
    }
    LaunchedEffect(Unit) {
        while (true) {
            kotlinx.coroutines.delay(60_000)
            clockTick = System.currentTimeMillis()
        }
    }
    val iranNow = SimpleDateFormat("HH:mm", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("Asia/Tehran")
    }.format(Date(clockTick))
    val nowMinutes = (iranNow.substringBefore(":").toIntOrNull() ?: 0) * 60 +
        (iranNow.substringAfter(":").toIntOrNull() ?: 0)
    val upcoming = prayerTimes.filter { it.key in setOf("Fajr", "Dhuhr", "Maghrib", "Isha") }
        .mapNotNull { item ->
            val h = item.time.substringBefore(":").toIntOrNull() ?: return@mapNotNull null
            val m = item.time.substringAfter(":").toIntOrNull() ?: return@mapNotNull null
            val minutes = h * 60 + m
            if (minutes > nowMinutes) item to minutes else null
        }.minByOrNull { it.second }
    val nextPrayer = upcoming?.first ?: prayerTimes.firstOrNull { it.key == "Fajr" }
    val remainingMinutes = upcoming?.second?.minus(nowMinutes)
        ?: prayerTimes.firstOrNull { it.key == "Fajr" }?.time?.let { time ->
            val h = time.substringBefore(":").toIntOrNull() ?: 0
            val m = time.substringAfter(":").toIntOrNull() ?: 0
            24 * 60 - nowMinutes + h * 60 + m
        }
    val remainingText = remainingMinutes?.let { "%02d:%02d".format(it / 60, it % 60) } ?: "--:--"
    val sunriseMinutes = prayerTimes.firstOrNull { it.key == "Sunrise" }?.time?.let { time ->
        val h = time.substringBefore(":").toIntOrNull() ?: return@let null
        val m = time.substringAfter(":").toIntOrNull() ?: return@let null
        h * 60 + m
    }
    val sunriseRemaining = sunriseMinutes?.let { if (it > nowMinutes) it - nowMinutes else 24 * 60 - nowMinutes + it }
    val sunriseRemainingText = sunriseRemaining?.let { "%02d:%02d".format(it / 60, it % 60) } ?: "--:--"

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .30f)),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment = Alignment.End) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = { refreshKey++ }, enabled = !loading) {
                    Icon(Icons.Default.Refresh, contentDescription = "به‌روزرسانی اوقات شرعی", tint = if (loading) MaterialTheme.colorScheme.onSurfaceVariant else navy)
                }
                Spacer(Modifier.weight(1f))
                Column(horizontalAlignment = Alignment.End) {
                    Text("اوقات شرعی", color = navy, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text(
                        SimpleDateFormat("EEEE، d MMMM", Locale("fa", "IR")).apply {
                            timeZone = TimeZone.getTimeZone("Asia/Tehran")
                        }.format(Date(clockTick)),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 10.sp
                    )
                }
                Spacer(Modifier.width(8.dp))
                Surface(
                    shape = CircleShape,
                    color = Color(0xFF176B45).copy(alpha = .12f),
                    modifier = Modifier.size(38.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Default.Mosque, contentDescription = null, tint = Color(0xFF176B45), modifier = Modifier.size(21.dp))
                    }
                }
            }
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Surface(
                    color = if (error) MaterialTheme.colorScheme.errorContainer else Color(0xFF176B45).copy(alpha = .10f),
                    shape = RoundedCornerShape(50)
                ) {
                    Text(
                        if (loading) "در حال بروزرسانی" else if (error) "نمایش اطلاعات ذخیره‌شده" else "زمان‌های امروز",
                        color = if (error) MaterialTheme.colorScheme.error else Color(0xFF176B45),
                        fontSize = 10.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
                Box {
                    OutlinedButton(
                        onClick = { menuExpanded = true },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 5.dp),
                        shape = RoundedCornerShape(50)
                    ) {
                        Icon(Icons.Default.LocationOn, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(selectedCityName, fontSize = 11.sp, maxLines = 1)
                        Icon(Icons.Default.ArrowDropDown, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                        prayerCities.forEach { option ->
                            DropdownMenuItem(
                                text = { Text(option.name, textAlign = TextAlign.End, modifier = Modifier.fillMaxWidth()) },
                                onClick = {
                                    selectedCityName = option.name
                                    prefs.edit().putString("city", option.name).apply()
                                    menuExpanded = false
                                }
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            if (loading && prayerTimes.isEmpty()) {
                Box(Modifier.fillMaxWidth().padding(vertical = 18.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(modifier = Modifier.size(25.dp), color = Color(0xFF176B45), strokeWidth = 2.dp)
                }
                Text("در حال دریافت زمان‌های شرعی شهر انتخاب‌شده…", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, modifier = Modifier.align(Alignment.CenterHorizontally))
            } else if (error && prayerTimes.isEmpty()) {
                Text(errorMessage.ifBlank { "دریافت زمان‌ها ممکن نشد؛ اتصال اینترنت را بررسی و دوباره تلاش کنید." }, color = MaterialTheme.colorScheme.error, fontSize = 11.sp, lineHeight = 17.sp)
            } else {
                val visibleTimes = prayerTimes.filter { it.key in setOf("Fajr", "Sunrise", "Dhuhr", "Maghrib") }
                visibleTimes.chunked(2).forEach { pair ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pair.forEach { entry ->
                            val symbol = when (entry.key) {
                                "Fajr" -> "🌄"
                                "Sunrise" -> "🌅"
                                "Dhuhr" -> "☀️"
                                else -> "🌇"
                            }
                            Surface(
                                modifier = Modifier.weight(1f),
                                color = Color(0xFF176B45),
                                shape = RoundedCornerShape(14.dp),
                                shadowElevation = 1.dp
                            ) {
                                Row(
                                    Modifier.fillMaxWidth().padding(horizontal = 11.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(entry.time, color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                                    Column(horizontalAlignment = Alignment.End) {
                                        Text(entry.label, color = Color.White.copy(alpha = .90f), fontSize = 11.sp, fontWeight = FontWeight.Medium)
                                        Text(symbol, fontSize = 16.sp)
                                    }
                                }
                            }
                        }
                        if (pair.size == 1) Spacer(Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(8.dp))
                }
                if (cachedTimesAreToday) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(15.dp),
                        color = Color.Transparent
                    ) {
                        Column(
                            Modifier.background(
                                Brush.linearGradient(listOf(Color(0xFF103A2D), Color(0xFF176B45))),
                                RoundedCornerShape(15.dp)
                            ).padding(13.dp),
                            horizontalAlignment = Alignment.End
                        ) {
                            Text("نماز بعدی", color = Color.White.copy(alpha = .78f), fontSize = 10.sp)
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(remainingText, color = Color.White, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold)
                                Spacer(Modifier.weight(1f))
                                Column(horizontalAlignment = Alignment.End) {
                                    Text(nextPrayer?.label ?: "اذان بعدی", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                                    Text(nextPrayer?.time ?: "--:--", color = Color.White.copy(alpha = .82f), fontSize = 11.sp)
                                }
                            }
                            Spacer(Modifier.height(7.dp))
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text("تا طلوع آفتاب  $sunriseRemainingText", color = Color.White.copy(alpha = .88f), fontSize = 11.sp)
                                Spacer(Modifier.weight(1f))
                                Text("زمان باقی‌مانده", color = Color.White.copy(alpha = .72f), fontSize = 10.sp)
                            }
                        }
                    }
                } else {
                    Text(
                        "زمان‌های ذخیره‌شده مربوط به روز دیگری است؛ برای شمارش معکوس دقیق، اینترنت را وصل و زمان‌ها را به‌روزرسانی کنید.",
                        color = MaterialTheme.colorScheme.error,
                        fontSize = 11.sp,
                        lineHeight = 17.sp
                    )
                }
            }
            if (error && prayerTimes.isNotEmpty()) {
                val cachedDate = prefs.getString("times_date_${city.name}", null)
                Text(
                    "آخرین دریافت: " + (cachedDate ?: "تاریخ نامشخص"),
                    color = MaterialTheme.colorScheme.error,
                    fontSize = 10.sp,
                    modifier = Modifier.align(Alignment.End).padding(top = 5.dp)
                )
            }
        }
    }
}
@Composable
private fun HomePage(navy: Color, gold: Color, cream: Color, onNavigate: (String) -> Unit) {
    LazyColumn(
        Modifier.fillMaxSize().background(cream).padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item { HomeDailyVerseCard(navy, gold) { onNavigate("آیه و حدیث روز") } }
        item { HomeMemorialArtwork() }
        item { PrayerTimesBar(navy, gold) }
        item { HomeMysticalSayingCard(navy, gold) { onNavigate("کلام عرفانی روز") } }
        item { TodayApprovedOccasionBanner(navy, gold) { onNavigate("تقویم") } }
        item {
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .24f)),
                elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)) {
                Row(Modifier.fillMaxWidth().padding(vertical = 13.dp, horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    StatCard("۵۸", "شهید", Modifier.weight(1f), navy)
                    StatCard("۲", "جاویدالاثر", Modifier.weight(1f), navy, "مصطفی قنبری\nغدیر جمشیدی")
                    StatCard("۳", "سردار شاخص", Modifier.weight(1f), navy, "حسن صوفی\nمحمدتقی ترکمنی\nمحمد الوندی")
                }
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.width(4.dp).height(22.dp).background(gold, RoundedCornerShape(4.dp)))
                Spacer(Modifier.width(8.dp))
                Text("دسترسی سریع", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold)
                Spacer(Modifier.weight(1f))
                Text("بخش‌های اصلی یادمان", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                HomeTile("پرونده‌های شهدا", "۵۸ نام و یاد", Icons.Default.Groups, Modifier.weight(1f), navy, gold) { onNavigate("شهدا") }
                HomeTile("ختم قرآن", "نذر تلاوت به یاد شهدا", Icons.Default.MenuBook, Modifier.weight(1f), navy, gold) { onNavigate("ختم قرآن") }
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                HomeTile("گالری یادمان", "اسناد و تصاویر", Icons.Default.PhotoLibrary, Modifier.weight(1f), navy, gold) { onNavigate("گالری") }
                HomeTile("همراهی با یادمان", "ارسال خاطره و اصلاح", Icons.Default.VolunteerActivism, Modifier.weight(1f), navy, gold) { onNavigate("ارسال اطلاعات به مدیر") }
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.width(4.dp).height(22.dp).background(gold, RoundedCornerShape(4.dp)))
                Spacer(Modifier.width(8.dp))
                Text("بخش‌های فرهنگی و پژوهشی", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold)
                Spacer(Modifier.weight(1f))
                Text("گنجینه یادمان", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
            }
        }
        item { MenuCard("تقویم ایثار و مناسبت‌ها", "روزشمار شمسی و مناسبت‌های تأییدشده", Icons.Default.CalendarMonth, navy) { onNavigate("تقویم") } }
        item { MenuCard("روزشمار دفاع مقدس", "رویدادها، عملیات‌ها و جبهه‌ها", Icons.Default.History, navy) { onNavigate("تاریخچه دفاع مقدس") } }
        item { MenuCard("جبهه‌ها و مناطق عملیاتی", "روایت حضور شهدا در جبهه‌ها", Icons.Default.Map, navy) { onNavigate("مناطق عملیاتی") } }
        item { MenuCard("یادمان شهدای گمنام", "بخش مستقل شهدای گمنام مدفون در مهاجران", Icons.Default.LocalFlorist, navy) { onNavigate("شهدای گمنام") } }
        item { MenuCard("کتابخانه اسناد و منابع", "کتاب‌ها، خبرها و اسناد پژوهشی", Icons.Default.LibraryBooks, navy) { onNavigate("کتابخانه و منابع") } }
        item { MenuCard("تنظیمات یادمان", "ظاهر، نمایش و حریم خصوصی", Icons.Default.Settings, navy) { onNavigate("تنظیمات") } }
        item { MenuCard("راهنما و حریم خصوصی", "روش استفاده و اعتبار منابع", Icons.Default.Policy, navy) { onNavigate("راهنما و حریم خصوصی") } }
        item { MenuCard("درباره یادمان شهدای مهاجران", "معرفی آرشیو و معیارهای پژوهش", Icons.Default.Info, navy) { onNavigate("درباره") } }
        item { Spacer(Modifier.height(8.dp)) }
    }
}

@Composable
private fun HomeTile(
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    modifier: Modifier,
    navy: Color,
    gold: Color,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier.heightIn(min = 116.dp).clickable { onClick() },
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 6.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .34f))
    ) {
        Column(
            Modifier.fillMaxWidth().padding(14.dp),
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(7.dp)
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.ChevronLeft, contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
                Spacer(Modifier.weight(1f))
                Surface(color = gold.copy(alpha = .17f), shape = RoundedCornerShape(15.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .32f))) {
                    Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(11.dp).size(27.dp))
                }
            }
            Text(title, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
        }
    }
}

@Composable
private fun HomeDailyVerseCard(navy: Color, gold: Color, onOpen: () -> Unit) {
    val day = java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_YEAR)
    val today = dailyWisdoms[(day - 1) % dailyWisdoms.size]
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onOpen() },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF176B45)),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Column(
            Modifier.fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(Brush.linearGradient(listOf(Color(0xFF0D5138), Color(0xFF176B45), Color(0xFF287A50))))
                .padding(18.dp),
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
private fun StatCard(number: String, label: String, modifier: Modifier, navy: Color, detail: String? = null) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFC6A45B).copy(alpha = .20f))
    ) {
        Column(
            Modifier.fillMaxWidth().padding(vertical = 13.dp, horizontal = 5.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(number, color = navy, fontSize = 23.sp, fontWeight = FontWeight.ExtraBold)
            Spacer(Modifier.height(2.dp))
            Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
            if (!detail.isNullOrBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(detail, color = navy, fontSize = 8.sp, lineHeight = 12.sp, textAlign = TextAlign.Center, fontWeight = FontWeight.Medium)
            }
        }
    }
}

@Composable
private fun MenuCard(title: String, subtitle: String, icon: androidx.compose.ui.graphics.vector.ImageVector, navy: Color, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onClick() },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFC6A45B).copy(alpha = .25f))
    ) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = RoundedCornerShape(14.dp), color = Color(0xFFC6A45B).copy(alpha = .17f),
                border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFC6A45B).copy(alpha = .28f)), modifier = Modifier.size(46.dp)) {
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
    Card(
        modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp),
        shape = RoundedCornerShape(17.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = .45f))
    ) {
        Column(
            Modifier.fillMaxWidth().padding(14.dp),
            horizontalAlignment = Alignment.End
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f).height(2.dp).background(
                    Brush.horizontalGradient(listOf(Color.Transparent, Color(0xFFC6A45B), Color(0xFFC6A45B)))
                ))
                Spacer(Modifier.width(10.dp))
                Text(title, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                body,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Right,
                fontSize = 12.sp,
                lineHeight = 22.sp
            )
        }
    }
}

internal fun displayDigits(value: String, enabled: Boolean): String {
    if (!enabled) return value
    return value.map { char -> if (char in '0'..'9') "۰۱۲۳۴۵۶۷۸۹"[char - '0'] else char }.joinToString("")
}

internal fun normalizeSearchText(value: String): String {
    return value
        .lowercase()
        .map { char ->
            when (char) {
                in '۰'..'۹' -> ('0'.code + (char.code - '۰'.code)).toChar()
                in '٠'..'٩' -> ('0'.code + (char.code - '٠'.code)).toChar()
                else -> char
            }
        }
        .joinToString("")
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
    val filters = listOf("همه", "علاقه‌مندی‌ها", "سردار شاخص", "جاویدالاثر", "طلبه شهید")
    val normalizedQuery = normalizeSearchText(query)
    val filtered = martyrs.filter { martyr ->
        val searchableText = normalizeSearchText(
            listOf(martyr.name, martyr.id, martyrInformation(martyr))
                .plus(martyr.tags)
                .joinToString(" ")
        )
        val matchesQuery = normalizedQuery.isBlank() || searchableText.contains(normalizedQuery)
        val matchesTag = when (activeFilter) {
            "همه" -> true
            "علاقه‌مندی‌ها" -> martyr.id in favoriteIds
            else -> activeFilter in martyr.tags
        }
        matchesQuery && matchesTag
    }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState()).padding(16.dp)
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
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
                    Icon(Icons.Default.MilitaryTech, contentDescription = null, tint = Color(0xFFC6A45B), modifier = Modifier.size(28.dp))
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Surface(color = MaterialTheme.colorScheme.surface.copy(alpha = .96f), shape = RoundedCornerShape(14.dp)) {
            Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment = Alignment.End) {
                Text("مبنای فهرست و بررسی", color = navy, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text("اسامی اولیه بر پایه گزارش‌های یادواره ۵۸ شهید شهر مهاجران گردآوری شده‌اند. پرونده زندگی‌نامه، تصویر، تاریخ‌ها و پیوندهای خانوادگی هر شهید جداگانه نیازمند تطبیق و تکمیل است.", color = MaterialTheme.colorScheme.onSurface, fontSize = 10.sp, lineHeight = 18.sp, textAlign = TextAlign.Right)
                Spacer(Modifier.height(6.dp))
                Text("منبع ۱: خبرگزاری تسنیم، ۷ اسفند ۱۳۹۶  ↗", color = Color(0xFF174735), fontSize = 10.sp, modifier = Modifier.clickable { uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1396/12/07/1667376/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D9%88-3-%D8%B3%D8%B1%D8%AF%D8%A7%D8%B1-%D8%B1%D8%B4%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF") })
                Text("منبع ۲: خبرگزاری تسنیم، ۱۹ بهمن ۱۳۹۷  ↗", color = Color(0xFF174735), fontSize = 10.sp, modifier = Modifier.clickable { uriHandler.openUri("https://www.tasnimnews.ir/fa/news/1397/11/19/1942736/%D9%87%D9%85%D8%AF%D8%A7%D9%86-%DB%8C%D8%A7%D8%AF%D9%88%D8%A7%D8%B1%D9%87-58-%D8%B4%D9%87%DB%8C%D8%AF-%D8%B4%D9%87%D8%B1-%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86-%D8%AF%D8%B1-%D8%B4%D8%A8-%D8%B4%D9%87%D8%A7%D8%AF%D8%AA-%D8%AD%D8%B6%D8%B1%D8%AA-%D8%B2%D9%87%D8%B1%D8%A7-%D8%B3-%D8%A8%D8%B1%DA%AF%D8%B2%D8%A7%D8%B1-%D9%85%DB%8C-%D8%B4%D9%88%D8%AF") })
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("فهرست ۵۸ شهید", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Text("برای هر نام، نشان گل لاله و متن معرفی اولیه نمایش داده می‌شود؛ عکس اختصاصی فقط پس از احراز هویت و مجوز انتشار قابل افزودن است.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 17.sp, textAlign = TextAlign.End)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = query,
            onValueChange = onQuery,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            placeholder = { Text("جست‌وجوی نام، شناسه، محل یا متن زندگی‌نامه") },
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
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (filtered.isEmpty()) {
                Column(
                    Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface, RoundedCornerShape(14.dp)).padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(Icons.Default.SearchOff, contentDescription = null, tint = Color.Gray, modifier = Modifier.size(30.dp))
                    Spacer(Modifier.height(8.dp))
                    Text("موردی پیدا نشد", color = navy, fontWeight = FontWeight.Bold)
                    Text("املای نام یا دسته‌بندی را بررسی کنید یا جست‌وجو را پاک کنید.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, textAlign = TextAlign.Center)
                }
            } else {
                filtered.forEach { martyr ->
                    Card(
                        Modifier.fillMaxWidth().clickable { onSelect(martyr) },
                        shape = RoundedCornerShape(15.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp)
                    ) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            IconButton(onClick = { onToggleFavorite(martyr.id) }) {
                                Icon(
                                    if (martyr.id in favoriteIds) Icons.Default.Star else Icons.Default.StarBorder,
                                    contentDescription = if (martyr.id in favoriteIds) "حذف از علاقه‌مندی‌ها" else "افزودن به علاقه‌مندی‌ها",
                                    tint = if (martyr.id in favoriteIds) Color(0xFFC6A45B) else Color.Gray
                                )
                            }
                            Spacer(Modifier.weight(1f))
                            Column(Modifier.weight(5f).padding(horizontal = 8.dp),
                                horizontalAlignment = Alignment.End) {
                                Text(martyr.name, color = navy, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                Text(martyr.id + if (martyr.tags.isNotEmpty()) " • " + martyr.tags.joinToString("، ") else "",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
                                Text(martyrShortDescription(martyr), color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 9.sp, maxLines = 2, lineHeight = 13.sp)
                            }
                            Box(
                                Modifier.size(66.dp).clip(RoundedCornerShape(14.dp))
                                    .background(MaterialTheme.colorScheme.surfaceVariant),
                                contentAlignment = Alignment.Center
                            ) {
                                Text("🌷", fontSize = 38.sp, lineHeight = 42.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}


private data class QuranPageVerse(
    val ayahNumber: Int,
    val ayahInSurah: Int,
    val surahName: String,
    val arabic: String,
    val translation: String
)

@Composable
private fun QuranPagePreview(
    page: Int,
    navy: Color,
    gold: Color,
    persianDigits: Boolean,
    onClose: () -> Unit,
    onPrevious: () -> Unit,
    onNext: () -> Unit
) {
    val context = LocalContext.current
    // Keep reading cache separate from khatm progress so backups stay small.
    val quranCache = remember { context.getSharedPreferences("quran_page_cache", android.content.Context.MODE_PRIVATE) }
    var verses by remember(page) { mutableStateOf<List<QuranPageVerse>>(emptyList()) }
    var loading by remember(page) { mutableStateOf(true) }
    var loadError by remember(page) { mutableStateOf("") }

    LaunchedEffect(page) {
        loading = true
        loadError = ""
        // Show a previously downloaded page immediately; refresh it online when possible.
        val cachedPage = quranCache.getString("quran_page_cache_$page", null)
        if (!cachedPage.isNullOrBlank()) {
            runCatching {
                val array = JSONArray(cachedPage)
                buildList {
                    for (i in 0 until array.length()) {
                        val item = array.getJSONObject(i)
                        add(QuranPageVerse(
                            ayahNumber = item.optInt("ayahNumber"),
                            ayahInSurah = item.optInt("ayahInSurah"),
                            surahName = item.optString("surahName"),
                            arabic = item.optString("arabic"),
                            translation = item.optString("translation")
                        ))
                    }
                }
            }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { verses = it }
        }
        try {
            verses = withContext(Dispatchers.IO) {
                fun requestEdition(edition: String): JSONArray {
                    val url = java.net.URL("https://api.alquran.cloud/v1/page/$page/$edition")
                    val connection = (url.openConnection() as java.net.HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 10000
                        readTimeout = 15000
                        setRequestProperty("Accept", "application/json")
                        setRequestProperty("User-Agent", "Shohadaye-Mohajeran-Android")
                    }
                    return try {
                        val code = connection.responseCode
                        if (code !in 200..299) error("دریافت متن قرآن ناموفق بود ($code)")
                        val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        val root = JSONObject(body)
                        if (root.optInt("code") != 200) error("پاسخ سرویس قرآن معتبر نیست.")
                        root.getJSONObject("data").getJSONArray("ayahs")
                    } finally {
                        connection.disconnect()
                    }
                }

                val arabicAyahs = requestEdition("quran-uthmani")
                val persianAyahs = requestEdition("fa.makarem")
                val translations = mutableMapOf<Int, String>()
                for (i in 0 until persianAyahs.length()) {
                    val item = persianAyahs.getJSONObject(i)
                    translations[item.optInt("number")] = item.optString("text")
                }
                buildList {
                    for (i in 0 until arabicAyahs.length()) {
                        val item = arabicAyahs.getJSONObject(i)
                        val surah = item.optJSONObject("surah") ?: JSONObject()
                        val number = item.optInt("number")
                        add(
                            QuranPageVerse(
                                ayahNumber = number,
                                ayahInSurah = item.optInt("numberInSurah"),
                                surahName = surah.optString("name", "قرآن کریم"),
                                arabic = item.optString("text"),
                                translation = translations[number].orEmpty()
                            )
                        )
                    }
                }
            }.also { freshVerses ->
                val cacheArray = JSONArray()
                freshVerses.forEach { verse ->
                    cacheArray.put(JSONObject()
                        .put("ayahNumber", verse.ayahNumber)
                        .put("ayahInSurah", verse.ayahInSurah)
                        .put("surahName", verse.surahName)
                        .put("arabic", verse.arabic)
                        .put("translation", verse.translation))
                }
                val cacheKey = "quran_page_cache_$page"
                val timeKey = "quran_page_cache_time_$page"
                val editor = quranCache.edit()
                    .putString(cacheKey, cacheArray.toString())
                    .putLong(timeKey, System.currentTimeMillis())
                val cachedPages = quranCache.all.keys
                    .filter { it.startsWith("quran_page_cache_time_") }
                    .mapNotNull { key -> key.removePrefix("quran_page_cache_time_").toIntOrNull()?.let { it to (quranCache.getLong(key, 0L)) } }
                    .toMutableList()
                cachedPages.removeAll { it.first == page }
                cachedPages.add(page to System.currentTimeMillis())
                cachedPages.sortedBy { it.second }.take((cachedPages.size - 20).coerceAtLeast(0)).forEach { (oldPage, _) ->
                    editor.remove("quran_page_cache_$oldPage")
                    editor.remove("quran_page_cache_time_$oldPage")
                }
                editor.apply()
            }
            if (verses.isEmpty()) loadError = "برای این صفحه متنی دریافت نشد."
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            loadError = "دریافت متن و ترجمه ممکن نشد. اتصال اینترنت را بررسی کنید و دوباره صفحه را باز کنید."
        } finally {
            loading = false
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFFFFFCF4)),
        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFC6A45B))
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = onClose) { Text("بستن") }
                Spacer(Modifier.weight(1f))
                Column(horizontalAlignment = Alignment.End) {
                    Text("مشاهده صفحه قرآن", color = navy, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                    Text("صفحه ${displayDigits(page.toString(), persianDigits)}", color = gold, fontSize = 12.sp)
                }
                Spacer(Modifier.width(6.dp))
                Icon(Icons.Default.MenuBook, contentDescription = null, tint = gold)
            }
            HorizontalDivider(color = Color(0xFFC6A45B), thickness = 1.dp)
            Spacer(Modifier.height(10.dp))
            when {
                loading && verses.isEmpty() -> {
                    CircularProgressIndicator(color = gold, modifier = Modifier.align(Alignment.CenterHorizontally))
                    Text("در حال دریافت آیات و ترجمه…", modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center, color = navy, fontSize = 12.sp)
                }
                loadError.isNotBlank() && verses.isEmpty() -> {
                    Text(loadError, modifier = Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.error, textAlign = TextAlign.End)
                    Text("متن قرآن از سرویس آنلاین دریافت می‌شود؛ برای مشاهده به اینترنت نیاز است.", modifier = Modifier.fillMaxWidth(), color = navy, fontSize = 11.sp, textAlign = TextAlign.End)
                }
                else -> {
                    verses.forEach { verse ->
                        Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalAlignment = Alignment.End) {
                            Text(
                                verse.surahName + "  •  آیه " + displayDigits(verse.ayahInSurah.toString(), persianDigits),
                                color = Color(0xFF9A7737), fontSize = 11.sp, fontWeight = FontWeight.Bold
                            )
                            Spacer(Modifier.height(5.dp))
                            Text(
                                verse.arabic + "  ﴿" + displayDigits(verse.ayahInSurah.toString(), persianDigits) + "﴾",
                                modifier = Modifier.fillMaxWidth(), color = Color(0xFF174735),
                                fontSize = 29.sp, lineHeight = 52.sp, textAlign = TextAlign.Right,
                                fontFamily = FontFamily.Serif, fontWeight = FontWeight.Medium
                            )
                            Spacer(Modifier.height(5.dp))
                            Text(
                                verse.translation.ifBlank { "ترجمه این آیه در دسترس نیست." },
                                modifier = Modifier.fillMaxWidth(), color = Color(0xFF55534D),
                                fontSize = 16.sp, lineHeight = 30.sp, textAlign = TextAlign.Right,
                                fontFamily = FontFamily.Serif
                            )
                            HorizontalDivider(color = Color(0xFFE6DCC7))
                        }
                    }
                    if (loadError.isNotBlank()) {
                        Text("اتصال برقرار نشد؛ نسخه ذخیره‌شده این صفحه نمایش داده می‌شود.",
                            modifier = Modifier.fillMaxWidth(), color = Color(0xFF8A7651),
                            fontSize = 10.sp, textAlign = TextAlign.End)
                    }
                    Text(
                        "متن عربی: رسم عثمانی  |  ترجمه فارسی: مکارم",
                        modifier = Modifier.fillMaxWidth(), color = Color(0xFF8A7651),
                        fontSize = 10.sp, textAlign = TextAlign.Center
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                OutlinedButton(onClick = onPrevious, enabled = page > 1) { Text("صفحه قبل") }
                OutlinedButton(onClick = onNext, enabled = page < 604) { Text("صفحه بعد") }
            }
        }
    }
}

@Composable
private fun QuranKhatmPage(navy: Color, gold: Color, persianDigits: Boolean) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()
    val scrollScope = rememberCoroutineScope()
    var previewPage by remember { mutableIntStateOf(0) }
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

    Column(Modifier.fillMaxSize().verticalScroll(scrollState).padding(16.dp), horizontalAlignment = Alignment.End) {
        Text("ختم قرآن کریم", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("سهمی از تلاوت؛ با ثبت بازه صفحات، پوشش واقعی قرآن محاسبه می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        if (previewPage in 1..604) {
            Spacer(Modifier.height(12.dp))
            QuranPagePreview(
                page = previewPage, navy = navy, gold = gold, persianDigits = persianDigits,
                onClose = { previewPage = 0 },
                onPrevious = { if (previewPage > 1) previewPage-- },
                onNext = { if (previewPage < 604) previewPage++ }
            )
        }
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
        fun showPreview(page: Int) {
            previewPage = page.coerceIn(1, QuranKhatmCoverage.PAGE_COUNT)
            scrollScope.launch { scrollState.animateScrollTo(0) }
        }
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
                    OutlinedButton(onClick={mode="juz"},modifier=Modifier.weight(1f),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(mode=="juz") Color(0xFF123B2D) else Color.LightGray,contentColor=if(mode=="juz") Color.White else navy)) { Icon(Icons.Default.Bookmark,null); Text("انتخاب جزء") }
                    OutlinedButton(onClick={mode="page"},modifier=Modifier.weight(1f),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(mode=="page") Color(0xFF123B2D) else Color.LightGray,contentColor=if(mode=="page") Color.White else navy)) { Icon(Icons.Default.GridView,null); Text("انتخاب صفحه") }
                }
                if(mode=="juz") {
                    Text("جزءهای خوانده‌نشده خاکستری و جزءهای تکمیل‌شده سبز می‌شوند.",fontSize=11.sp,color=MaterialTheme.colorScheme.onSurfaceVariant)
                    val starts=listOf(1,22,42,62,82,102,121,142,162,182,201,222,242,262,282,302,322,342,362,382,402,422,442,462,482,502,522,542,562,582)
                    starts.chunked(5).forEachIndexed { ri,row -> Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(5.dp)) {
                        row.forEachIndexed { ci,from -> val n=ri*5+ci+1; val to=if(n==30)604 else starts[n]-1; val done=(from..to).all{it in coveredPages}
                            OutlinedButton(onClick={showPreview(from);if(!done)saveSelectedPages((from..to).toSet(),"جزء $n")},modifier=Modifier.weight(1f).heightIn(min=46.dp),contentPadding=PaddingValues(1.dp),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(done) Color(0xFF28734A) else Color(0xFFECE8DA),contentColor=if(done) Color.White else Color(0xFF66736A))) { Column(horizontalAlignment=Alignment.CenterHorizontally){Icon(if(done) Icons.Default.CheckCircle else Icons.Default.Circle,null,Modifier.size(15.dp));Text("جزء "+displayDigits(n.toString(),persianDigits),fontSize=10.sp)} }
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
                                OutlinedButton(onClick={showPreview(p);if(!selected)saveSelectedPages(setOf(p),"سوره $name، صفحه $p")},modifier=Modifier.weight(1f).heightIn(min=38.dp),contentPadding=PaddingValues(0.dp),colors=ButtonDefaults.outlinedButtonColors(containerColor=if(selected) Color(0xFF28734A) else Color(0xFFECE8DA),contentColor=if(selected) Color.White else Color(0xFF66736A))) { Text(displayDigits(p.toString(),persianDigits),fontSize=11.sp) }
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
                        val nextTotalPages = totalPages + update.newlyCoveredPages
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
            }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF123B2D))) {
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

private data class MysticalSaying(
    val text: String,
    val author: String,
    val source: String,
    val reflection: String,
    val sourceUrl: String,
    val topic: String = "یاد خدا و بندگی"
)

private val mysticalSayings = listOf(
    MysticalSaying(
        "دعا، تصمیم بر ترک مخالفت و عزم بر ترک گناه است.",
        "آیت‌الله العظمی محمدتقی بهجت",
        "در محضر بهجت، جلد ۱، صفحه ۱۳۶؛ نقل مرکز رسمی تنظیم و نشر آثار آیت‌الله بهجت",
        "دعا تنها گفتن خواسته‌ها نیست؛ در این بیان، دعا با تصمیم عملی برای دوری از نافرمانی خدا پیوند خورده است.",
        "https://bahjat.ir/fa"
    ),
    MysticalSaying(
        "هر روز طرف صبح که از خواب بیدار می‌شوید، قصد جدّی کنید که هر عملی پیش آید، رضای خدا عزّاسمه را مراعات خواهم کرد.",
        "علامه سیدمحمدحسین طباطبایی",
        "نامه اخلاقی به جوانی در پاسخ به درخواست دستورالعمل؛ مراقبه و محاسبه نفس",
        "این سفارش بر نیت آگاهانه در آغاز روز و مراقبت از رفتار در طول روز تأکید دارد.",
        "https://eheyat.com/مراقبه-محاسبه-نفس-ديدگاه-علّامه-طباطبايی/"
    ),
    MysticalSaying(
        "برو و آنچه از نیکی می‌دانی درست عمل کن و بدان که تو عارف خواهی بود.",
        "آیت‌الله سیدعلی قاضی طباطبایی",
        "نقل از سیره و توصیه‌های اخلاقی ایشان در گفت‌وگو با فرزندشان",
        "در این توصیه، راه عرفان از عمل درست به دانسته‌های نیک و بندگی صادقانه می‌گذرد، نه از ادعا و نمایش.",
        "https://hadana.ir/توجه-آیت-الله-قاضی-به-مسائل-اجتماعی-از/"
    ),
    MysticalSaying(
        "عالم محضر خداست؛ در محضر خدا معصیت نکنید.",
        "امام خمینی",
        "صحیفه امام؛ بیانات درباره حضور خداوند و مراقبت از رفتار",
        "یاد خدا فقط یک مفهوم ذهنی نیست؛ توجه به حضور او باید در رفتار، گفتار و تصمیم‌های روزانه اثر بگذارد.",
        "https://emam.com/posts/view/2504"
    ),
    MysticalSaying(
        "مشارطه آن است که در اول روز با خود شرط کند که امروز بر خلاف فرموده خداوند رفتار نکند.",
        "امام خمینی",
        "شرح حدیث جنود عقل و جهل؛ مباحث اخلاقی مشارطه، مراقبه و محاسبه",
        "برای خودسازی می‌توان روز را با یک عهد روشن آغاز کرد، در طول روز مراقب آن بود و شب عملکرد خود را سنجید.",
        "https://emam.com/posts/view/5134",
        "مراقبه و عهد روزانه"
    ),
    MysticalSaying(
        "توجه، مراقبه؛ به یاد خدا باش و خدا را فراموش نکن.",
        "علامه سیدمحمدحسین طباطبایی",
        "نقل شاگرد از سفارش پایانی علامه؛ وبگاه هدانا، بخش حالات مناجات و عبادت",
        "این سفارش کوتاه، یاد خدا را به تمرینی پیوسته پیوند می‌دهد: توجه قلبی، مراقبت از غفلت و بازگشت دوباره به یاد پروردگار.",
        "https://hadana.ir/%D8%A7%D8%B3%D8%B1%D8%A7%D8%B1%DB%8C-%D8%B4%DA%AF%D9%81%D8%AA-%D8%A7%D8%B2-%D8%A8%D9%86%D8%AF%DA%AF%DB%8C-%D9%86%DA%A9%D8%A7%D8%AA%DB%8C-%D8%B4%D9%86%DB%8C%D8%AF%D9%86%DB%8C-%D8%A7%D8%B2-%D8%B2%D9%86/",
        "یاد خدا و مراقبه"
    ),
    MysticalSaying(
        "به یاد خدا باش تا خدا به یادت باشد؛ اگر خدا به یاد انسان بود، از جهل رهایی می‌یابد و در دشواری‌ها تنها نمی‌ماند.",
        "علامه سیدمحمدحسین طباطبایی",
        "روایت نقل‌شده از سفارش علامه به یکی از شاگردان؛ وبگاه هدانا، بخش سفارش به یاد خدا",
        "ذکر خدا تنها تکرار لفظی نیست؛ یادآوری آگاهانه خدا در تصمیم‌ها و دشواری‌های زندگی، دل را به او متوجه می‌کند. این نقل به صورت روایتِ نقل‌شده در منبع درج شده است.",
        "https://hadana.ir/%D8%A7%D8%B3%D8%B1%D8%A7%D8%B1%DB%8C-%D8%B4%DA%AF%D9%81%D8%AA-%D8%A7%D8%B2-%D8%A8%D9%86%D8%AF%DA%AF%DB%8C-%D9%86%DA%A9%D8%A7%D8%AA%DB%8C-%D8%B4%D9%86%DB%8C%D8%AF%D9%86%DB%8C-%D8%A7%D8%B2-%D8%B2%D9%86/",
        "ذکر و حضور قلب"
    ),
    MysticalSaying(
        "از اموری که انسان را اعانت می‌کند بر تحصیل حضور قلب، مراقبه از وقت است.",
        "امام خمینی",
        "شرح صد و ده نکته اخلاقی از کلمات امام خمینی، نکته ۱۲؛ حضور قلب",
        "وقت نماز را زمان دیدار و مناجات با خدا بدانیم و پیش از نماز، دل را از پراکندگی‌ها تا حد توان آرام کنیم.",
        "https://emam.com/posts/view/4759",
        "حضور قلب در نماز"
    ),
    MysticalSaying(
        "مناجات شعبانیه از مناجات‌هایی است که اگر انسان دنبالش برود و فکر در او بکند، انسان را به یک جایی می‌رساند.",
        "امام خمینی",
        "گزیده بیانات امام خمینی درباره مناجات شعبانیه؛ مؤسسه تنظیم و نشر آثار امام خمینی",
        "دعا و مناجات را با تأمل بخوانیم؛ هدف تنها تمام‌کردن الفاظ نیست، بلکه فهم ادب بندگی و توجه به عظمت خداوند است.",
        "https://isf.icpikw.ir/fa/NewsPrint.aspx?ID=3059",
        "دعا و مناجات"
    )
)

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
private fun HomeMysticalSayingCard(navy: Color, gold: Color, onOpen: () -> Unit) {
    val day = java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_YEAR)
    val saying = mysticalSayings[(day - 1) % mysticalSayings.size]
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onOpen() },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
        elevation = CardDefaults.cardElevation(defaultElevation = 3.dp)
    ) {
        Column(
            Modifier.fillMaxWidth()
                .background(Brush.linearGradient(listOf(Color(0xFF123B2D), Color(0xFF1D6045), Color(0xFF8A6A39))))
                .padding(17.dp),
            horizontalAlignment = Alignment.End
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Surface(color = Color.White.copy(alpha = .13f), shape = RoundedCornerShape(50)) {
                    Text("یاد خدا و سلوک الی‌الله", color = Color.White, fontSize = 10.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                }
                Spacer(Modifier.weight(1f))
                Text("کلام عرفانی روز", color = Color(0xFFE7D09A), fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(12.dp))
            Text("«" + saying.text + "»", color = Color.White, fontSize = 17.sp,
                lineHeight = 31.sp, textAlign = TextAlign.Right, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(9.dp))
            Text(saying.author, color = Color(0xFFE7D09A), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            Text("برای خواندن برداشت و منبع، لمس کنید ←", color = Color.White.copy(alpha = .82f), fontSize = 10.sp)
        }
    }
}

@Composable
private fun MysticalSayingPage(navy: Color, gold: Color) {
    val day = java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_YEAR)
    val todayIndex = (day - 1) % mysticalSayings.size
    var selectedIndex by remember { mutableIntStateOf(todayIndex) }
    val saying = mysticalSayings[selectedIndex]
    val context = LocalContext.current
    val cream = MaterialTheme.colorScheme.background
    Column(
        Modifier.fillMaxSize().background(cream).verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.End
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
            elevation = CardDefaults.cardElevation(defaultElevation = 5.dp)
        ) {
            Column(
                Modifier.fillMaxWidth()
                    .background(Brush.linearGradient(listOf(Color(0xFF123B2D), Color(0xFF1D6045), Color(0xFF9A7737))))
                    .padding(20.dp),
                horizontalAlignment = Alignment.End
            ) {
                Text("چراغی برای دل و جان", color = Color(0xFFE7D09A), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("کلام عرفانی روز", color = Color.White, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold)
                Text("هر روز، سخنی از عارفان درباره پیوند با خداوند", color = Color.White.copy(alpha = .82f), fontSize = 11.sp)
                Spacer(Modifier.height(14.dp))
                Surface(color = Color.White.copy(alpha = .13f), shape = RoundedCornerShape(50)) {
                    Text("سخن " + (selectedIndex + 1) + " از " + mysticalSayings.size, color = Color.White,
                        fontSize = 10.sp, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .28f)),
            elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
        ) {
            Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.End) {
                Text("✦", color = gold, fontSize = 25.sp)
                Spacer(Modifier.height(8.dp))
                Text("«" + saying.text + "»", color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 21.sp, lineHeight = 38.sp, textAlign = TextAlign.Right, fontWeight = FontWeight.Medium)
                Spacer(Modifier.height(16.dp))
                Text(saying.author, color = navy, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(5.dp))
                Surface(color = gold.copy(alpha = .14f), shape = RoundedCornerShape(50)) {
                    Text("موضوع: " + saying.topic, color = navy, fontSize = 10.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                }
                Spacer(Modifier.height(6.dp))
                Text(saying.source, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        SectionCard("برداشت امروز", saying.reflection)
        Spacer(Modifier.height(8.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
                Text("منبع و امانت در نقل", color = navy, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                Text("این بخش به یاد خدا، محبت و قرب الهی و راه بندگی می‌پردازد. متن نقل‌شده و توضیح تدوین‌کننده از یکدیگر جدا هستند؛ در موارد نقل غیرمستقیم، انتساب با احتیاط بیان می‌شود.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 18.sp,
                    textAlign = TextAlign.Right)
                TextButton(onClick = {
                    try {
                        context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(saying.sourceUrl)))
                    } catch (_: Exception) { }
                }) {
                    Text("مشاهده منبع نقل", color = navy)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = { selectedIndex = (selectedIndex + 1) % mysticalSayings.size }) {
                Text("روز بعد", color = navy)
            }
            Text("مرور کلام‌ها", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
            TextButton(onClick = { selectedIndex = Math.floorMod(selectedIndex - 1, mysticalSayings.size) }) {
                Text("روز قبل", color = navy)
            }
        }
        OutlinedButton(
            onClick = {
                val shareText = "کلام عرفانی روز\n«" + saying.text + "»\n— " + saying.author + "\n" + saying.source + "\n\n" + saying.sourceUrl
                val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(android.content.Intent.EXTRA_TEXT, shareText)
                }
                context.startActivity(android.content.Intent.createChooser(intent, "اشتراک‌گذاری کلام عرفانی"))
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp)
        ) {
            Icon(Icons.Default.Share, contentDescription = null)
            Spacer(Modifier.width(7.dp))
            Text("اشتراک‌گذاری کلام امروز")
        }
        Spacer(Modifier.height(14.dp))
    }
}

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
            colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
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

internal fun martyrInformation(martyr: Martyr): String {
    val biography = when (martyr.name) {
        "مسلم مولایی", "مسلم ملایی" -> """در سال ۱۳۴۵ در شهر مهاجران و در خانواده‌ای مذهبی به دنیا آمد. در ۱۵ بهمن ۱۳۵۹ به جبهه اعزام شد و پس از چهار ماه برای دیدار خانواده به مرخصی آمد؛ پس از بازگشت دیگر به خانه بازنگشت. ۱۶ اسفند ۱۳۶۳ در منطقه سرپل‌ذهاب بر اثر اصابت گلوله به شهادت رسید. بنا بر روایت خانواده، از کودکی به نماز اول وقت و رعایت احترام پدر و مادر پایبند بود. در متن ارسالی خانواده، این بیت نیز آمده است: «دوست دارم راه من یابد ادامه / من به خون غلطان شوم چون علی‌اکبر بمیرم»"""
        "حسن صوفی" -> "فرزند محمدعلی؛ متولد ۱۳۴۱ در همدان. پس از پیوستن به سپاه، مسئولیت‌هایی در تیپ ویژه شهدا و سپاه همدان برعهده داشت و در عملیات‌های کردستان حضور یافت. ۲۶ اسفند ۱۳۶۳ در عملیات بدر، منطقه هورالهویزه، پس از ۱۹ ساعت نبرد به شهادت رسید."
        "محسن خلجی" -> "در آرشیو محلی مهاجران، مطالبی با عنوان این شهید از جمله تصویر دوران نوجوانی، دست‌نوشته، تصاویر تشییع و مزار گردآوری شده است. این موارد سرنخ پژوهشی‌اند؛ انتساب هر سند و تصویر و اجازه بازنشر باید جداگانه بررسی شود. تا زمان تطبیق، جزئیات زندگی‌نامه به‌عنوان اطلاعات قطعی نمایش داده نمی‌شود."
        "رضا سلیمانی" -> "در ۱۱سالگی به جبهه اعزام شد. آرشیو محلی سن شهادت را ۱۳ یا ۱۴ سال ذکر کرده است؛ پیکر او به مشهد منتقل و سپس به زادگاهش بازگردانده شد."
        "علی‌اکبر زنجانی" -> "متولد مهاجران در ۲ بهمن ۱۳۴۳؛ ۲۸ بهمن ۱۳۶۳ در بوکان به شهادت رسید."
        "قربانعلی عظیمی" -> "نام قربانعلی عظیمی در فهرست شهدای یادواره مهاجران آمده و در همان گزارش در گروه دو طلبه شهید معرفی شده است. جزئیات زندگی، تاریخ و محل شهادت در منابع فعلاً نیازمند تطبیق با پرونده رسمی و اسناد خانواده است؛ بنابراین از درج تاریخ یا روایت تأییدنشده خودداری شده است."
        "پرویز الهی" -> "متولد مهاجران؛ در ۱۳سالگی به جبهه رفت. بنا بر روایت آرشیو محلی، هنگام تهیه مهمات در منطقه ماووت عراق بر اثر بمباران و اصابت ترکش به شهادت رسید و پیکرش در گلزار شهدای مهاجران به خاک سپرده شد."
        "مصطفی قنبری", "غدیر جمشیدی" -> "در فهرست یادواره شهدای مهاجران، در گروه جاویدالاثرها معرفی شده است."
        "قاسم عیوضی" -> "در ۲۰ دی ۱۳۶۵ و جریان عملیات کربلای ۵ در شلمچه، جعفر لشکریِ مجروح را به اورژانس رساند و هنگام بازگشت بر اثر اصابت ترکش به شهادت رسید."
        "عشقعلی ابراهیمی" -> "متولد ۱ خرداد ۱۳۲۲ در مهاجران؛ پس از پیروزی انقلاب به سپاه پیوست و به‌عنوان پاسدار در جبهه حضور یافت. ۷ دی ۱۳۶۲ در منطقه سورکو، بانه، بر اثر اصابت ترکش به شهادت رسید."
        "بیرامعلی حیدری" -> "بر پایه روایت ارسالی با انتساب به نوید شاهد همدان، در ۱ شهریور ۱۳۴۷ در روستای مهاجران به دنیا آمد؛ مادرش را در شش‌ماهگی از دست داد و در کنار پدر به کشاورزی پرداخت. به‌دلیل کمی سن چند بار از اعزام بازماند و بنا بر همین روایت در سال ۱۳۶۳ عازم جبهه شد. در ادامه همان متن، تاریخ شهادت ۳۰ بهمن ۱۳۶۲ در جبهه چنگوله بر اثر ترکش خمپاره ذکر شده است؛ این تاریخ پیش از سال اعزام است و قابل جمع نیست. در یک رکورد جداگانه نیز تولد ۷ فروردین ۱۳۴۴، شهادت ۲۶ دی ۱۳۶۵ و محل شهادت شلمچه در عملیات کربلای ۵ ثبت شده است. این دو روایت متعارض‌اند؛ هیچ‌یک به‌عنوان تاریخ قطعی تأیید نشده و تا تطبیق با سند اصلی و خانواده، اختلاف حفظ می‌شود."
        "عشقعلی صادقی" -> "متولد ۱۷ آذر ۱۳۴۶ در مهاجران. در لشکر انصارالحسین (ع) خدمت کرد و در کربلای ۵ مجروح شد؛ ۴ اردیبهشت ۱۳۶۷ در منطقه ماووت بر اثر اصابت ترکش به سر و سینه به شهادت رسید."
        "شمس‌الله امینی" -> "در وصیت‌نامه، خود را فرزند نعمت‌الله و اهل مهاجران معرفی کرده است. تاریخ تولد ۲۹ شهریور ۱۳۴۶ و شهادت ۲۵ آبان ۱۳۶۱ در سومار ثبت شده است."
        "اروجعلی آلباد" -> "متولد ۱ آذر ۱۳۴۶ در مهاجران. تحصیلات ابتدایی را تا سال دوم ادامه داد و سپس به کشاورزی پرداخت. ۱۶ اسفند ۱۳۶۳ در بمباران هوایی پادگان ابوذر، منطقه سرپل‌ذهاب، به شهادت رسید."
        "مرتضی بختیاری" -> "متولد ۴ شهریور ۱۳۴۳ در مهاجران. تا پایان دوره راهنمایی تحصیل کرد و پس از انقلاب به بسیج پیوست. ۱۰ دی ۱۳۶۵ در جزیره مجنون بر اثر اصابت ترکش شهید شد."
        "جعفر حیدری" -> "متولد ۹ خرداد ۱۳۴۲ در مهاجران. پس از تشکیل خانواده در سال ۱۳۶۴، در زمستان ۱۳۶۵ به جبهه رفت و در منطقه شلمچه به شهادت رسید."
        "احمد رشیدی" -> "متولد ۱۳۴۴ در مهاجران. برای دفاع از مناطق غرب کشور به جبهه رفت و ۷ دی ۱۳۶۲ در محور سردشت و بانه، بر اثر اصابت ترکش در درگیری به شهادت رسید."
        "غلام سلیمانی" -> "متولد ۱۳۳۰ در مهاجران؛ پس از پیروزی انقلاب به سپاه پاسداران پیوست و از آغاز جنگ در جبهه حضور یافت. ۵ مرداد ۱۳۶۱ در ارتفاعات کامیاران به شهادت رسید."
        "محمد الوندی" -> "متولد ۹ فروردین ۱۳۳۸ در مهاجران. پس از ازدواج در سال ۱۳۶۱ صاحب دو دختر شد و در دوران دفاع مقدس به سپاه پیوست. ۲۲ دی ۱۳۶۵ در منطقه شلمچه بر اثر اصابت گلوله به شهادت رسید."
        "مهدی جمعه" -> "از شهدای مهاجران؛ نام او در کنار نام مجید جمعه در فهرست شهدا آمده است. نسبت خانوادگی میان این دو نفر در این برنامه احراز نشده است."
        "مجید جمعه" -> "از شهدای مهاجران؛ نام او در کنار نام مهدی جمعه در فهرست شهدا آمده است. نسبت خانوادگی میان این دو نفر در این برنامه احراز نشده است."
        "یدالله زارعی" -> "از شهدای مهاجران؛ یکی از چند شهید با نام خانوادگی زارعی در فهرست مهاجران. نسبت خانوادگی با دیگر هم‌نامان احراز نشده است."
        "مهدی زارعی" -> "از شهدای مهاجران؛ یکی از چند شهید با نام خانوادگی زارعی در فهرست مهاجران. نسبت خانوادگی با دیگر هم‌نامان احراز نشده است."
        "علی اسماعیلی" -> "از شهدای مهاجران؛ نام او در کنار نام صفدر اسماعیلی در فهرست شهدا آمده است. نسبت خانوادگی میان این دو نفر در این برنامه احراز نشده است."
        "صفدر اسماعیلی" -> "از شهدای مهاجران؛ نام او در کنار نام علی اسماعیلی در فهرست شهدا آمده است. نسبت خانوادگی میان این دو نفر در این برنامه احراز نشده است."
        else -> "نام ${martyr.name} در فهرست ۵۸ شهید یادواره شهر مهاجران ثبت شده است. این فهرست بر پایه گزارش‌های یادواره خبرگزاری تسنیم منتشر شده و ارتباط نام با یادمان مهاجران را نشان می‌دهد؛ اما به‌تنهایی برای تعیین تاریخ و محل تولد، نحوه و محل شهادت، یگان خدمتی، محل دفن یا جزئیات زندگی کافی نیست. برای حفظ امانت، اطلاعات فردیِ تأییدنشده حدس زده نشده است. با دریافت و تطبیق اسناد خانواده، بنیاد شهید یا منابع معتبر، زندگی‌نامه و مدارک این پرونده تکمیل خواهد شد.\n\nمنبع فهرست: خبرگزاری تسنیم، گزارش یادواره ۵۸ شهید شهر مهاجران، ۱۹ بهمن ۱۳۹۷ و گزارش پیشین ۷ اسفند ۱۳۹۶."
    }
    return if (biography.length >= 50) biography else biography +
        " برای تکمیل روایت این شهید، بررسی اسناد خانواده، پرونده بنیاد شهید و منابع معتبر محلی ضروری است. تا زمان تأیید مدارک، جزئیات تاریخی تازه‌ای به این متن افزوده نمی‌شود."
}

internal fun martyrLeaderQuote(martyr: Martyr): String {
    return """«شهیدان، امروز هم ما را در این راه نگه داشته‌اند.»

این سخن، درباره جایگاه و اثر ماندگار همه شهیدان است و در این پرونده به‌عنوان سخن عمومی رهبر انقلاب درباره شهدا درج شده است؛ نه نقل‌قولی اختصاصی درباره زندگی یا شخصیت ${martyr.name}.

منبع: بیانات در دیدار اعضای کنگره ملی بزرگداشت ۲۴ هزار شهید تهران
تاریخ: ۳ بهمن ۱۴۰۲
آرشیو متن بیانات: https://khameneiarchive.com/speech-2340"""
}

internal fun martyrMemorialNote(martyr: Martyr): String {
    val passages = listOf(
        "نام هر شهید بخشی از حافظه زنده یک شهر است. یادآوری نام ${martyr.name} فرصتی است تا نسل امروز بداند آرامش و امنیت امروز، با فداکاری انسان‌هایی به دست آمده که نامشان باید با احترام و امانت روایت شود. این یادداشت برای بزرگداشت مقام شهید نوشته شده و ادعای تازه‌ای درباره جزئیات زندگی ایشان نیست.",
        "در دفتر یادمان مهاجران، نام ${martyr.name} تنها یک نام در فهرست نیست؛ نشانی از پیوند یک خانواده و یک شهر با روزهای دشوار دفاع از میهن است. زنده نگه‌داشتن این نام، یعنی پاسداشت خاطره‌ها، احترام به خانواده‌های شهدا و تلاش برای رساندن حقیقت به نسل‌های بعد. این متن، یادداشت ادبی و بزرگداشت است، نه سند تاریخی.",
        "یاد شهیدان زمانی ماندگارتر می‌شود که نامشان با دقت، احترام و روایت درست همراه باشد. نام ${martyr.name} در یادمان شهدای مهاجران ثبت شده است و شایسته است هر خاطره، تصویر و سند مربوط به ایشان با کمک خانواده و منابع معتبر گردآوری شود. تا آن زمان، حرمت نام ایشان را با پرهیز از نقل مطالب تأییدنشده حفظ می‌کنیم.",
        "این صفحه بهانه‌ای است برای مکثی کوتاه در برابر نام ${martyr.name} و همه شهیدانی که یادشان در تاریخ مهاجران باقی مانده است. وظیفه ما فقط نوشتن چند سطر نیست؛ باید امانت‌دار خاطره خانواده‌ها باشیم، اسناد را درست نگهداری کنیم و اجازه ندهیم نام و یاد این عزیزان فراموش شود. این عبارت، متن یادبودِ افزوده‌شده برای ادای احترام است.",
        "هر نام در این یادمان، دریچه‌ای به یک روایت ارزشمند و مسئولیتی برای آیندگان است. نام ${martyr.name} نیز باید با احترام در حافظه جمعی مهاجران باقی بماند. اگر خانواده، همرزمان یا همشهریان خاطره و سندی دارند، ثبت آن با ذکر منبع می‌تواند این پرونده را پربارتر و دقیق‌تر کند؛ بی‌آنکه چیزی به زندگی شهید نسبت داده شود که هنوز تأیید نشده است."
    )
    val index = Math.floorMod(martyr.name.hashCode(), passages.size)
    return passages[index] + "\n\nاین بخش، متن فرهنگی و ادبیِ افزوده‌شده توسط تدوین‌کننده برنامه است و جایگزین زندگی‌نامه، وصیت‌نامه یا سند تاریخی نیست."
}

internal fun martyrNameDisambiguation(name: String): String = when (name) {
    "حسن صوفی", "رجبعلی صوفی" ->
        "در فهرست یادواره، «حسن صوفی» و «رجبعلی صوفی» دو نام مستقل‌اند. این پرونده فقط مربوط به «$name» است؛ تشابه نام خانوادگی به‌تنهایی نشانه نسبت خانوادگی نیست."
    "محمدتقی ترکمنی", "محمدصادق ترکمنی" ->
        "«محمدتقی ترکمنی» و «محمدصادق ترکمنی» دو نام جداگانه در فهرست ۵۸ شهید هستند. این پرونده را با شهید هم‌نام‌خانواده دیگر یکی نگیرید."
    "غلامعلی سلیمانی", "کمندعلی سلیمانی", "غلام سلیمانی", "حسن سلیمانی" ->
        "در فهرست یادواره چهار نام جداگانه آمده است: غلامعلی سلیمانی، کمندعلی سلیمانی، غلام سلیمانی و حسن سلیمانی. این پرونده مربوط به «$name» است؛ نسبت خانوادگی میان این افراد از این فهرست نتیجه نمی‌شود."
    "علی باقری", "علیرضا باقری" ->
        "«علی باقری» و «علیرضا باقری» دو مدخل مستقل در فهرست یادواره‌اند. این پرونده مربوط به «$name» است."
    "رمضان بهرامی", "رمضان نجاری", "رمضان یقینی", "فضلعلی نجاری" ->
        "در فهرست یادواره سه شهید با نام کوچک رمضان و نام خانوادگی متفاوت ثبت شده‌اند: رمضان بهرامی، رمضان نجاری و رمضان یقینی. «فضلعلی نجاری» نیز نامی مستقل است و نباید با «فرضعلی زارعی» اشتباه شود. این پرونده مربوط به «$name» است."
    "یدالله زارعی", "مهدی زارعی", "فرضعلی زارعی", "نایب‌علی زارعی" ->
        "در فهرست یادواره نام‌های یدالله، مهدی، فرضعلی و نایب‌علی زارعی جداگانه ثبت شده‌اند. اشتراک نام خانوادگی به‌تنهایی نسبت برادری یا خویشاوندی را ثابت نمی‌کند؛ نسبت خانوادگی این افراد در این برنامه احراز نشده است. این پرونده مربوط به «$name» است."
    "علی مولایی", "نباتعلی مولایی", "ماشاالله ملایی", "مسلم ملایی" ->
        "نام‌های مولایی و ملایی در فهرست با املای متفاوت ثبت شده‌اند. هنگام جستجو، املای دقیق نام کامل «$name» را بررسی کنید."
    "جعفر حیدری", "بیرامعلی حیدری", "محمود حیدری" ->
        "در فهرست یادواره سه نام جداگانه با نام خانوادگی حیدری ثبت شده‌اند: جعفر، بیرامعلی و محمود. این پرونده مربوط به «$name» است."
    else -> ""
}

private fun martyrShortDescription(martyr: Martyr): String = martyrInformation(martyr)

@Composable
private fun MemorialArtworkTile(name: String, modifier: Modifier = Modifier) {
    val initials = name.trim().split(Regex("\\s+")).take(2).mapNotNull { it.firstOrNull()?.toString() }.joinToString(" ")
    Box(
        modifier.clip(RoundedCornerShape(16.dp)).background(
            Brush.linearGradient(listOf(Color(0xFF123B2D), Color(0xFF1D6045), Color(0xFFB18A4A)))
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
    val context = LocalContext.current
    // Try the original host first, then two image proxies. Encode only host/path.
    var sourceAttempt by remember(url) { mutableIntStateOf(0) }
    val imageRequest = remember(url, sourceAttempt) {
        val source = when (sourceAttempt) {
            0 -> url
            1 -> "https://images.weserv.nl/?url=${Uri.encode(url.substringAfter("://"))}"
            else -> "https://wsrv.nl/?url=${Uri.encode(url.substringAfter("://"))}"
        }
        ImageRequest.Builder(context)
            .data(source)
            .crossfade(true)
            .addHeader("Referer", "https://yaransaleh.blogfa.com/")
            .addHeader("User-Agent", "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36")
            .build()
    }
    SubcomposeAsyncImage(
        model = imageRequest,
        onError = { _: coil.compose.AsyncImagePainter.State.Error -> if (sourceAttempt < 2) sourceAttempt += 1 },
        contentDescription = title,
        modifier = modifier.border(2.dp, Color(0xFFC6A45B), RoundedCornerShape(14.dp)).padding(3.dp).clip(RoundedCornerShape(11.dp)).background(MaterialTheme.colorScheme.surfaceVariant),
        contentScale = ContentScale.Crop,
        loading = {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = Color(0xFFC6A45B), modifier = Modifier.size(24.dp))
            }
        },
        error = {
            Box(Modifier.fillMaxSize()) {
                MemorialArtworkTile(title, Modifier.fillMaxSize())
                Text(
                    "تصویر آرشیوی در دسترس نیست؛ این طرح، عکس واقعی شهید نیست",
                    modifier = Modifier.align(Alignment.BottomCenter)
                        .fillMaxWidth().background(Color(0xDD0D3025)).padding(5.dp),
                    color = Color.White, fontSize = 8.sp, textAlign = TextAlign.Center
                )
            }
        }
    )
}

@Composable
private fun GalleryPage(navy: Color, gold: Color) {
    val uriHandler = LocalUriHandler.current
    val archiveUrl = "https://yaransaleh.blogfa.com/category/13"

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("گالری اسناد تصویری شهدای مهاجران", color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(
            "تصاویر تا زمان بررسی هویت، ارتباط با مهاجران و مجوز بازنشر در برنامه نمایش داده نمی‌شوند.",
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
                Text("شرط انتشار تصویر", color = navy, fontWeight = FontWeight.Bold)
                Text(
                    "تا وقتی هویت افراد، ارتباط تصویر با شهدای مهاجران و اجازه صاحب اثر یا خانواده تأیید نشده باشد، تصویر در نسخه عمومی برنامه نمایش داده نمی‌شود.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp,
                    lineHeight = 19.sp, textAlign = TextAlign.End
                )
                TextButton(onClick = { uriHandler.openUri(archiveUrl) }) {
                    Text("بررسی آرشیو منبع")
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        SectionCard(
            "گالری تصاویر؛ در انتظار تأیید",
            "برای جلوگیری از انتساب اشتباه، فعلاً هیچ تصویر آرشیوی در برنامه نمایش داده نمی‌شود. تصاویر فقط پس از احراز ارتباط قطعی با مهاجران، شناسایی درست افراد و دریافت اجازه بازنشر به گالری افزوده خواهند شد. در پرونده هر شهید نیز نشان گل لاله نمایش داده می‌شود؛ نه تصویر تأییدنشده."
        )
    }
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
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF123B2D))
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
    var category by remember { mutableStateOf("اصلاح اطلاعات") }
    var author by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var source by remember { mutableStateOf("") }
    var permission by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    val categories = listOf("اصلاح اطلاعات", "خاطره و روایت", "معرفی شهید", "پیشنهاد")

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("ارسال اطلاعات به مدیر", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text(
            "اطلاعات، خاطره یا اصلاحیه را جداگانه آماده کنید و از طریق پیام‌رسان یا ایمیل دلخواه برای مدیر بفرستید. هیچ مطلبی خودکار در برنامه منتشر نمی‌شود.",
            color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 21.sp, textAlign = TextAlign.End
        )
        Spacer(Modifier.height(12.dp))
        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = androidx.compose.foundation.BorderStroke(1.dp, gold.copy(alpha = .35f))
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
                Text("ارسال در ایتا و روبیکا", color = navy, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text("برای همراهی و تکمیل یادمان، مطالب و اسناد را به این شماره ارسال کنید:", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, textAlign = TextAlign.End)
                Spacer(Modifier.height(6.dp))
                Text("۰۹۱۸۵۸۵۸۸۵۳", color = navy, fontSize = 21.sp, fontWeight = FontWeight.ExtraBold)
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                setPackage("ir.rubika.app")
                                putExtra(android.content.Intent.EXTRA_TEXT, "سلام، برای تکمیل یادمان شهدای مهاجران پیام می‌فرستم.")
                            }
                            runCatching { context.startActivity(intent) }.onFailure { feedback = "روبیکا نصب نیست یا امکان بازکردن آن وجود ندارد. شماره ۰۹۱۸۵۸۵۸۸۵۳ را در روبیکا جست‌وجو کنید." }
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF176B45))
                    ) { Text("ارسال با روبیکا", color = Color.White) }
                    Button(
                        onClick = {
                            val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                setPackage("org.eitaa.messenger")
                                putExtra(android.content.Intent.EXTRA_TEXT, "سلام، برای تکمیل یادمان شهدای مهاجران پیام می‌فرستم.")
                            }
                            runCatching { context.startActivity(intent) }.onFailure { feedback = "ایتا نصب نیست یا امکان بازکردن آن وجود ندارد. شماره ۰۹۱۸۵۸۵۸۸۵۳ را در ایتا جست‌وجو کنید." }
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF159A83))
                    ) { Text("ارسال با ایتا", color = Color.White) }
                }
                Text("پس از بازشدن پیام‌رسان، شماره را جست‌وجو و پیام را ارسال کنید.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, textAlign = TextAlign.End)
            }
        }
        Spacer(Modifier.height(12.dp))
        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp), horizontalAlignment = Alignment.End) {
                Text("موضوع پیام", color = navy, fontWeight = FontWeight.Bold)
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
                    label = { Text("نام شما یا نسبت با شهید (اختیاری)") }
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = body,
                    onValueChange = { body = it.take(5000); feedback = "" },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 5,
                    maxLines = 10,
                    label = { Text("متن اطلاعات یا خاطره") },
                    placeholder = { Text("نام شهید و توضیح دقیق مورد را بنویسید…") }
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = source,
                    onValueChange = { source = it.take(700) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                    label = { Text("منبع، تاریخ یا توضیح مدرک (اختیاری)") }
                )
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = permission, onCheckedChange = { permission = it })
                    Spacer(Modifier.width(6.dp))
                    Text(
                        "اجازه می‌دهم این مطلب برای بررسی در اختیار مدیر قرار بگیرد؛ انتشار عمومی نیازمند تأیید جداگانه است.",
                        color = MaterialTheme.colorScheme.onSurface, fontSize = 11.sp, lineHeight = 18.sp,
                        modifier = Modifier.weight(1f), textAlign = TextAlign.End
                    )
                }
                Button(
                    onClick = {
                        if (body.isBlank()) {
                            feedback = "لطفاً متن اطلاعات یا خاطره را وارد کنید."
                        } else {
                            val message = buildString {
                                appendLine("موضوع: $category")
                                appendLine("نام/نسبت ارسال‌کننده: ${author.ifBlank { "اعلام نشده" }}")
                                appendLine("اجازه ارائه برای بررسی: ${if (permission) "بله" else "اعلام نشده"}")
                                if (source.isNotBlank()) appendLine("منبع یا توضیح مدرک: $source")
                                appendLine()
                                append(body.trim())
                                appendLine()
                                appendLine()
                                append("ارسال‌شده از برنامه شهدای مهاجران")
                            }
                            try {
                                val sendIntent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(android.content.Intent.EXTRA_SUBJECT, "اطلاعات ارسالی | شهدای مهاجران")
                                    putExtra(android.content.Intent.EXTRA_TEXT, message)
                                }
                                context.startActivity(android.content.Intent.createChooser(sendIntent, "ارسال برای مدیر"))
                                feedback = "صفحه انتخاب پیام‌رسان یا ایمیل باز شد؛ ارسال نهایی پس از انتخاب مخاطب و زدن دکمه ارسال انجام می‌شود."
                            } catch (_: Exception) {
                                feedback = "برنامه‌ای برای اشتراک‌گذاری در دسترس نیست. متن را کپی کنید و جداگانه برای مدیر بفرستید."
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF123B2D))
                ) {
                    Icon(Icons.Default.Send, contentDescription = null, tint = Color.White)
                    Spacer(Modifier.width(7.dp))
                    Text("آماده‌سازی و ارسال برای مدیر", color = Color.White)
                }
                if (feedback.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    Text(feedback, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 18.sp, textAlign = TextAlign.End)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        SectionCard(
            "روند بررسی",
            "پس از ارسال، مدیر باید نام شهید، ارتباط مطلب با مهاجران، منبع و اجازه انتشار را بررسی کند. ارسال پیام به معنی تأیید یا انتشار آن نیست. برای عکس و سند، آن‌ها را در همان پیام‌رسان به پیام پیوست کنید."
        )
        Text(
            "حریم خصوصی: برنامه پیام را روی گوشی ذخیره نمی‌کند و خودش آن را به اینترنت نمی‌فرستد؛ متن فقط پس از انتخاب برنامه و مخاطب، با اقدام خود شما ارسال می‌شود.",
            color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 19.sp, textAlign = TextAlign.End
        )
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
            ResearchSource("زندگی‌نامه آزاده روحانی قربانعلی عظیمی؛ نیازمند تعیین وضعیت در فهرست","وبلاگ حدیث بهشتیان","۱۵ بهمن ۱۳۹۷","زندگی‌نامه و وضعیت اسارت","https://hadisbeheshtian.blogfa.com/category/4","صفحه او را متولد ۱ فروردین ۱۳۲۸ در مهاجران و فرزند صفر معرفی می‌کند؛ از تحصیل حوزوی، اسارت در ۲۳ اردیبهشت ۱۳۶۱، آزادی در ۳ شهریور ۱۳۶۹ و درگذشت در ۳۰ مهر ۱۳۷۹ بر اثر عوارض دوران اسارت و ایست قلبی خبر می‌دهد.","این روایت با برداشت معمول از عنوان «شهید» به‌عنوان شهادت مستقیم در میدان نبرد تفاوت دارد؛ باید پرونده بنیاد شهید و علت رسمی فوت بررسی شود. تا آن زمان نباید تاریخ ۱۳۷۹ یا عنوان وضعیت او بدون توضیح قطعی شود.","منبع محلی؛ وضعیت نیازمند تطبیق"),
            ResearchSource("آرشیو محلی تصاویر و اسناد شهدای مهاجران","وبلاگ نقطه وصل","آرشیو قدیمی؛ تاریخ مطالب متفاوت","آرشیو محلی","https://yaransaleh.blogfa.com/category/13","تصاویر و عناوین محلی از جمله علی‌اکبر زنجانی، محسن خلجی، رضا سلیمانی، وصیت‌نامه‌ای با عنوان نایب‌علی ترکمن و تصاویر گلزار شهدای مهاجران.","آرشیو قدیمی از شمارش‌های ۵۵ و ۵۷ شهید نیز استفاده کرده است؛ عنوان تصویر به‌تنهایی هویت، تعلق قطعی یا اجازه بازنشر را ثابت نمی‌کند.","منبع محلی؛ نیازمند تطبیق"),
            ResearchSource("آرشیو قدیمی «مختصری از شهدای مهاجران»","وبلاگ شهدای مهاجران","مطالب آرشیوی؛ تاریخ‌ها نیازمند بازبینی","آرشیو محلی","https://shohadayemohajeran.blogfa.com/category/3","سرنخ‌هایی برای تطبیق نام‌ها، خاطرات و تصاویر شهدای مهاجران؛ برای مقایسه با فهرست ۵۸ نفره و یافتن اطلاعات تکمیلی استفاده می‌شود.","عنوان قدیمی آرشیو از شمارش ۵۷ شهید یاد می‌کند؛ این اختلاف به‌تنهایی دلیل حذف یا اضافه‌کردن نام نیست. هر تصویر و زندگی‌نامه باید جداگانه با هویت شهید و خانواده تطبیق داده شود.","منبع تکمیلی؛ نیازمند بررسی"),
            ResearchSource("زندگی‌نامه روحانی شهید علی‌اکبر زنجانی","حدیث بهشتیان؛ شهدای روحانی همدان","تاریخ انتشار در صفحه مشخص نیست","زندگی‌نامه","https://hadisbeheshtian.blogfa.com/?p=6","نام پدر، تاریخ تولد و تاریخ شهادت را ثبت کرده و او را متولد مهاجران و شهید بوکان معرفی می‌کند.","تاریخ‌های این صفحه با روایت آرشیو محلی نقطه وصل اختلاف دارد؛ تاریخ قطعی تا تطبیق با سند خانواده یا بنیاد شهید تعیین نمی‌شود.","منبع تکمیلی؛ اختلاف ثبت‌شده"),
            ResearchSource("زندگی‌نامه روحانی شهید علی‌اکبر زنجانی؛ رکورد با تاریخ‌های متفاوت","وبلاگ حدیث بهشتیان؛ شهدای روحانی بهار","تاریخ انتشار در صفحه مشخص نیست","زندگی‌نامه","https://hadisbeheshtian.blogfa.com/category/4","نام پدر را عبدالله ثبت می‌کند و تاریخ تولد را ۱۰ آبان ۱۳۴۴ در مهاجران و شهادت را ۱۷ بهمن ۱۳۶۳ در بوکان می‌داند؛ ادامه متن درباره یتیمی، سرپرستی عمو و تحصیل حوزوی در قم توضیح می‌دهد.","با آرشیو نقطه وصل (۲ بهمن ۱۳۴۳ و ۲۸ بهمن ۱۳۶۳) و متن ارسالی کاربر اختلاف دارد. این منبع نیز محلی است؛ هیچ‌یک از تاریخ‌ها بدون سند رسمی قطعی نیست.","منبع تکمیلی؛ اختلاف ثبت‌شده"),
            ResearchSource("تصویر و یادداشت محلی درباره رضا سلیمانی؛ ادعای سن پایین","وبلاگ نقطه وصل","۲۳ مرداد ۱۳۹۰","سرنخ پژوهشی","https://yaransaleh.blogfa.com/1390/05","آرشیو تصویری او را با عنوان «تصویر شهید ۱۳ساله مهاجران» معرفی می‌کند و در متن کوتاهی می‌گوید در ۱۱سالگی اعزام شده و در ۱۳ یا ۱۴سالگی شهید شده است.","سن و جزئیات فقط در یک یادداشت کوتاه و بدون تاریخ دقیق یا سند هویتی آمده‌اند؛ تصویر به پرونده شهید متصل یا در برنامه نمایش داده نمی‌شود تا تطبیق انجام شود.","سرنخ آرشیوی؛ نیازمند احراز"),
            ResearchSource("روایت تصویری قاسم عیوضی در کربلای ۵","خبرگزاری تسنیم","۳ مهر ۱۳۹۲","خاطرات و تصاویر","https://www.tasnimnews.ir/fa/news/1392/07/03/148089/","شرح عکس از انتقال جعفر لشکری مجروح به اورژانس توسط قاسم عیوضی و شهادت عیوضی بر اثر ترکش هنگام بازگشت؛ عکاس محمود بدرفر.","شرح عکس، زندگی‌نامه کامل یا تاریخ دقیق شهادت نیست؛ جزئیات تکمیلی نیازمند سند مستقل است.","روایت تصویری منتشرشده"),
            ResearchSource("زندگی‌نامه شهید احمد رشیدی؛ نوید شاهد همدان","نوید شاهد همدان","۱۱ بهمن ۱۴۰۰","زندگی‌نامه","https://hamedan.navideshahed.com/fa/news/528198/","تولد پنجم تیر ۱۳۴۴ در مهاجران، حضور داوطلبانه در جبهه و شهادت هفتم دی ۱۳۶۲ در محور سردشت و بانه بر اثر ترکش؛ محل دفن گلزار شهدای مهاجران.","این صفحه منبع مستقیم و اختصاصی شهید است؛ متن پرونده باید با همین تاریخ دقیق هماهنگ شود.","منبع رسمی اختصاصی"),
            ResearchSource("کانال نوید شاهد همدان؛ آرشیو زندگینامه و وصایا","نوید شاهد همدان در تلگرام","آرشیو کانال","آرشیو محلی","https://t.me/s/navideshahedehamedan","کانال معرفی‌شده به‌عنوان پایگاه جامع ایثار و شهادت استان همدان؛ دارای پیوند مستقیم به پرونده احمد رشیدی و مطالب زندگی‌نامه و وصیت‌نامه سایر شهدا.","استانی بودن کانال به معنی ارتباط همه مطالب با مهاجران نیست؛ هر مطلب باید نام، زادگاه و مشخصات فردی جداگانه تطبیق داده شود.","سرچشمه رسمی برای جست‌وجو؛ نیازمند تطبیق"),
            ResearchSource("آرشیو تصویری شهدای مهاجران و دست‌نوشته‌ها","وبلاگ نقطه وصل","مرداد ۱۳۹۰ و آرشیوهای مرتبط","آرشیو محلی","https://yaransaleh.blogfa.com/category/15","فهرست آرشیو نام تصاویر شهید رضا سلیمانی، نوجوانی و مزار شهید محسن خلجی، تصاویر همرزمان و تشییع، تصویر علی‌اکبر زنجانی و دست‌نوشته‌ای منسوب به محسن خلجی را ثبت کرده است. همچنین فایلی با عنوان «وصیت‌نامه شهید نایبعلی ترکمن» در فهرست دیده می‌شود.","این‌ها فعلاً عنوان و سرنخ آرشیوی‌اند؛ محتوای دست‌نوشته و هویت همه افراد داخل تصاویر مستقلاً تطبیق نشده است. نام «نایبعلی ترکمن» با «نایب‌علی زارعی» فهرست ۵۸ نفره یکی فرض نمی‌شود. مطابق تصمیم پروژه، این عکس‌ها به‌عنوان عکس شخصی شهدا نمایش داده نمی‌شوند.","سرنخ آرشیوی؛ نیازمند احراز"),
            ResearchSource("یادداشت محلی درباره علی‌اکبر زنجانی","وبلاگ نقطه وصل","۱۱ آبان ۱۳۹۱","زندگی‌نامه","https://yaransaleh.blogfa.com/category/13","او را متولد مهاجران معرفی می‌کند و تاریخ‌های ۲ بهمن ۱۳۴۳ برای تولد و ۲۸ بهمن ۱۳۶۳ برای شهادت در بوکان می‌آورد.","تاریخ‌ها با متن ارسالی و منبع دیگر اختلاف دارند؛ این وبلاگ منبع رسمی نیست و تاریخ قطعی از آن استخراج نمی‌شود.","سرنخ محلی؛ اختلاف ثبت‌شده"),
            ResearchSource("زندگی‌نامه و وصیت‌نامه شهید حسن صوفی در آرشیو نقطه وصل","وبلاگ محلی نقطه وصل","۲۳ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/post/17","سال تولد ۱۳۴۱، تحصیل تا دیپلم، پیوستن به سپاه در ۱۳۶۰، مسئولیت‌های تیپ ویژه شهدا و سپاه همدان، حضور در عملیات‌های کردستان و اعزام نهایی برای عملیات بدر را شرح می‌دهد.","ادامه مطلب در صفحه ناقص است؛ منبع وبلاگی است و تاریخ و جزئیات باید با پرونده رسمی تطبیق داده شوند.","منبع محلی؛ شرح تکمیلی"),
            ResearchSource("زندگی‌نامه دانش‌آموز شهید پرویز الهی","وبلاگ محلی نقطه وصل","۱۰ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/category/13","روایت محلی از تحصیل، علاقه به اعزام در نوجوانی، حضور در جبهه و شهادت در ماووت بر اثر بمباران و ترکش را نقل می‌کند.","سن، دستکاری شناسنامه و تاریخ‌های دقیق در منبع مستقل تأیید نشده‌اند؛ به‌عنوان روایت آرشیوی و نیازمند تطبیق نگهداری می‌شود.","منبع محلی؛ نیازمند تأیید"),
            ResearchSource("زندگی‌نامه و گزیده وصیت‌نامه شهید حسن صوفی","وبلاگ محلی نقطه وصل","۲۳ مرداد ۱۳۹۰","زندگی‌نامه و وصیت‌نامه","https://yaransaleh.blogfa.com/post/17","زادروز ۱۳۴۱ در همدان، پیوستن به سپاه در ۱۳۶۰، مسئولیت‌های تیپ ویژه شهدا و بسیج همدان، حضور در عملیات‌های کردستان و شهادت ۲۶ اسفند ۱۳۶۳ در هورالهویزه طی عملیات بدر را شرح می‌دهد؛ گزیده‌هایی از وصیت‌نامه نیز منتشر شده است.","منبع محلی است؛ با این حال متن مشخص و کامل‌تری نسبت به خلاصه قبلی دارد. تاریخ و جزئیات نهایی باید با پرونده رسمی تطبیق داده شوند.","منبع محلی؛ شرح تفصیلی"),
            ResearchSource("زندگی‌نامه شهید مسلم مولایی","وبلاگ محلی نقطه وصل","۱۰ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/category/13","تولد ۱۳۴۵ در مهاجران، اعزام ۱۵ بهمن ۱۳۵۹، شهادت ۱۶ اسفند ۱۳۶۳ در سرپل‌ذهاب بر اثر اصابت گلوله، نماز اول وقت و ادب او را گزارش می‌کند.","با متن ارسالی کاربر هم‌خوانی دارد؛ نام در فهرست رسمی یادواره گاهی «ملایی» ثبت شده، اما عنوان اختصاصی این روایت «مولایی» است.","منبع محلی؛ هم‌خوان با سند ارسالی"),
            ResearchSource("پیام بستگان درباره سالگرد شهید صفر سلطانی","اخبار رسمی مهاجران؛ تلگرام","آرشیو کانال؛ تاریخ دقیق پیام در نتیجه جست‌وجو روشن نیست","خانواده و مشخصات شهادت","https://t.me/s/Mohajerankhabar/15603","پیام ارسالی بستگان، تولد ۱۳۴۴ و شهادت ۲۸ بهمن ۱۳۶۲ در چنگوله (والفجر ۵) را ذکر می‌کند و از او با عنوان عمو یاد می‌کند.","نام فرستنده و نسبت دقیق خانوادگی در پیام مشخص نیست؛ اطلاعات به‌عنوان روایت بستگان ثبت می‌شود و نباید با دیگر افراد هم‌نام اشتباه شود.","روایت محلیِ بستگان"),
            ResearchSource("گزارش دیدار با خانواده شهید نصرت‌الله حسنی در مهاجران","ایران مدیکال اینفو؛ بازنشر خبر استانی","حدود ۱۴۰۲","خانواده و پیوند محلی","https://iranmedicalinfo.com/health-provincial-news/55661/","گزارش از دیدار مسئولان انجمن کتابخانه‌های عمومی شهرستان بهار با مادر شهید نصرت‌الله حسنی در شهر مهاجران؛ این خبر پیوند خانوادگی و محلی پرونده را تقویت می‌کند.","این گزارش زندگی‌نامه یا تاریخ دقیق شهادت را ارائه نمی‌کند؛ جزئیات موجود در پرونده بر اساس سرنخ‌های دیگر حفظ شده است.","تأیید تکمیلی پیوند محلی"),
            ResearchSource("آرشیو تصاویر و دست‌نوشته‌های منتسب به شهید محسن خلجی","وبلاگ محلی نقطه وصل","مرداد ۱۳۹۰","آرشیو اسناد","https://yaransaleh.blogfa.com/category/13","آرشیو نام چند تصویر از دوران نوجوانی، تشییع و مزار محسن خلجی و فایلی با عنوان دست‌نوشته شهید را فهرست می‌کند.","صرف نام فایل برای تأیید محتوای سند یا هویت تصویر کافی نیست. تصاویر اختصاصی طبق سیاست برنامه به‌عنوان عکس پرونده نمایش داده نمی‌شوند؛ متن دست‌نوشته فقط پس از بررسی اصل فایل قابل انتساب است.","سرنخ آرشیوی؛ نیازمند بررسی اصل سند"),
            ResearchSource("یادداشت زندگی شهید حسن صوفی","وبلاگ سفرنامه عشق","۱ مهر ۱۳۹۲","زندگی‌نامه","https://fav90.blogfa.com/1392/07","سال تولد ۱۳۴۳ در همدان، مسئولیت فرماندهی بسیج همدان و شهادت در عملیات بدر و مفقودالاثر بودن را ذکر می‌کند.","با سال تولد ۱۳۴۱ در متن وصیت‌نامه ارسالی اختلاف دارد؛ وبلاگ منبع رسمی پرونده نیست و جزئیات باید با اسناد خانواده و بنیاد شهید بررسی شود.","سرنخ محلی؛ اختلاف ثبت‌شده"),
            ResearchSource("زندگی‌نامه شهید حسن صوفی؛ گزارش تکمیلی","خبرگزاری تسنیم","۱۷ شهریور ۱۳۹۹","زندگی‌نامه","https://www.tasnimnews.ir/fa/news/1399/06/17/2342964/","گزارش درباره تولد سوم آذر ۱۳۴۱ در همدان، پیوستن به سپاه، مسئولیت‌های سازمانی و فرماندهی بسیج همدان؛ همچنین گزیده‌ای از وصیت‌نامه درباره دعا، نماز جمعه، عزاداری اهل‌بیت و پرهیز از تحمیل هزینه رفاهی بر بنیاد شهید.","این گزارش برای سوابق حسن صوفی مفید است، اما برای جزئیات دقیق محل و تاریخ شهادت و پیوند محلی با مهاجران باید اسناد پرونده بررسی شود.","گزارش خبری اختصاصی؛ نیازمند تطبیق پرونده"),
            ResearchSource("گزارش دیدار با خانواده شهید نصرت‌الله حسنی","نشاط شهر بهار؛ کانال تلگرام","آرشیو کانال؛ تاریخ انتشار در نتیجه مشخص نیست","خانواده و خاطرات","https://telegram.me/s/neshateshahr?q=%23%D8%A7%D8%AE%D8%A8%D8%A7%D8%B1_%D9%85%D9%87%D8%A7%D8%AC%D8%B1%D8%A7%D9%86","گزارش دیدار مسئولان شهرستان بهار با خانواده شهید نصرت‌الله حسنی در مهاجران؛ می‌گوید او در سال ۱۳۶۲ و در ۱۷سالگی در چنگوله عراق به شهادت رسیده است.","گزارش محلی فقط سال، سن و محل شهادت را پشتیبانی می‌کند؛ تاریخ دقیق و زندگی‌نامه کامل در آن موجود نیست.","سرنخ محلی مشخص؛ جزئیات محدود"),
            ResearchSource("کانال اخبار رسمی مهاجران؛ فراخوان تکمیل کتاب شهدای شهر","اخبار رسمی مهاجران در تلگرام","آرشیو کانال","منبع محلی","https://t.me/s/MohajeranKhabar","در فراخوانی از خانواده‌ها و همرزمان خواسته شده عکس، فیلم، سند و خاطرات شهدا را برای تکمیل کتاب شهدای مهاجران ارسال کنند؛ شناسه اعلام‌شده در پیام: @Shohadaaaii.","فراخوان، منبع دریافت و تکمیل سند است نه تأیید محتوای هر پیام؛ مطالب ارسالی باید با خانواده یا اصل مدرک تطبیق داده شوند.","راه ارتباط پژوهشی محلی"),
            ResearchSource("آرشیو نقطه وصل؛ زندگی‌نامه شهید دانش‌آموز پرویز الهی","وبلاگ محلی نقطه وصل","۱۰ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/1390/05","شرح تحصیل در مدرسه قیام و مدرسه امام حسین (ع) تا دوم راهنمایی، اشتیاق به حضور در جبهه در سن پایین، روایت اعزام با وجود مخالفت اولیه به‌دلیل سن، حضور در منطقه جنوب‌غرب ماووت برای تهیه مهمات، شهادت بر اثر بمباران و انتقال پیکر به گلزار شهدای مهاجران. متن آرشیو تاریخ دقیق تولد و شهادت را ذکر نمی‌کند.","این روایت محلی و قدیمی است. ادعای دستکاری شناسنامه فقط به‌عنوان نقل وبلاگ ثبت می‌شود و تأیید مستقل ندارد؛ تاریخ‌های دقیق نیز از این منبع قابل استخراج نیست.","زندگی‌نامه محلی؛ بدون تاریخ دقیق"),
            ResearchSource("آرشیو تصویری شهدای مهاجران؛ تصاویر و دست‌نوشته‌های منسوب به محسن خلجی","وبلاگ محلی نقطه وصل","مرداد ۱۳۹۰","آرشیو تصویری و اسناد","https://yaransaleh.blogfa.com/category/15","فهرست آرشیو نام چند تصویر با عنوان‌های «دوران نوجوانی شهید محسن خلجی»، «دست‌نوشته شهید محسن خلجی»، تصاویر تشییع و مزار او و عکس‌هایی از همرزمان را ثبت کرده است. همچنین تصویر شهید رضا سلیمانی و سرنخ وصیت‌نامه نایبعلی ترکمن در همین مجموعه فهرست شده‌اند.","عنوان فایل‌ها به‌تنهایی اصالت تصویر، هویت همه افراد داخل عکس یا محتوای دست‌نوشته را اثبات نمی‌کند. تصاویر و اسناد تا دریافت و بررسی اصل فایل و تطبیق هویت و مجوز انتشار، در پرونده شخصی شهدا نمایش داده نمی‌شوند؛ مطابق تصمیم پروژه، نشان لاله جایگزین عکس اختصاصی است.","فهرست آرشیو برای پژوهش و تطبیق؛ نه مجوز انتشار عکس"),
            ResearchSource("آرشیو نقطه وصل؛ زندگی‌نامه و وصیت‌نامه شهید حسن صوفی","وبلاگ محلی نقطه وصل","۲۳ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/post/17","متن تفصیلی درباره تولد در سال ۱۳۴۱ در همدان، تحصیلات تا دیپلم، پیوستن به سپاه در ۱۳۶۰، مسئولیت‌های ارزیابی و پرسنلی، فرماندهی بسیج همدان، حضور در عملیات‌های دربندیخان، والفجر ۲ و ۵ و میمک، و شهادت ۲۶ اسفند ۱۳۶۳ در عملیات بدر در هورالهویزه. همچنین بخش‌هایی از وصیت‌نامه درباره خانواده، دعا، نماز جمعه و حضور برادران در دفاع از انقلاب نقل شده است.","این منبع آرشیو محلی است؛ اطلاعات آن با گزارش‌های تسنیم هم‌پوشانی دارد، اما برای ثبت قطعی جزئیات باید با پرونده بنیاد شهید و اصل وصیت‌نامه تطبیق شود.","زندگی‌نامه و فرازهای وصیت‌نامه؛ منبع مستقیم آرشیوی"),
            ResearchSource("نرم‌افزار وصایای شهدای شهرستان بهار؛ آرشیو ۱۲۰ شهید","هیئت رزمندگان شهرستان بهار","۲۵ فروردین ۱۳۹۰","آرشیو محلی","https://razmandegan-bahar.blogfa.com/post/731","معرفی یک نرم‌افزار/کتاب موبایل شامل وصیت‌نامه‌ها، نامه‌ها و زندگی‌نامه‌های ۱۲۰ شهید شهرستان بهار. صفحه، شش بخش دانلود چندپاره را معرفی می‌کند و می‌تواند سرنخ مهمی برای بازیابی اسناد شهدای مهاجران باشد.","فایل‌های قدیمی چندپاره از مسیرهای میزبانی Persiangig در دسترس پایدار این بررسی نبودند؛ محتوای داخل نرم‌افزار مشاهده و راستی‌آزمایی نشده است. تا دریافت و بررسی فایل‌ها، هیچ متن یا مشخصه‌ای از آن به پرونده شهیدی نسبت داده نمی‌شود.","سرنخ آرشیوی مهم؛ محتوای فایل هنوز بررسی نشده"),
            ResearchSource("فرهنگ اعلام شهدای استان همدان؛ مجموعه مرجع بنیاد شهید","دفتر پژوهش‌های فرهنگی بنیاد شهید و امور ایثارگران؛ نشر شاهد","چاپ اول ۱۳۹۳؛ معرفی‌شده در کتابخانه تخصصی دفاع مقدس همدان","کتاب مرجع","https://ktd-hamedan.blogfa.com/1394/08","معرفی کتابی با ۷۰۱۸ مدخل و اطلاعات زندگی‌نامه‌ای شهدای استان همدان؛ شامل مشخصات فردی، تولد، محل تولد، تحصیلات، شغل، یگان، مسئولیت، نحوه و تاریخ شهادت و محل دفن در مواردی که داده موجود بوده است.","این صفحه معرفی کتاب است و متن مدخل‌های شهدا را ارائه نمی‌کند؛ برای تأیید هر شهید باید نسخه کتاب و مدخل مربوطه دیده شود.","مرجع معتبر برای پیگیری؛ مدخل‌ها هنوز بررسی نشده"),
            ResearchSource("آرشیو نقطه وصل؛ زندگی‌نامه شهید مسلم مولایی","وبلاگ نقطه وصل","۱۰ مرداد ۱۳۹۰","زندگی‌نامه","https://yaransaleh.blogfa.com/1390/05","متن زندگی‌نامه محلی درباره تولد در مهاجران، اعزام در ۱۵ بهمن ۱۳۵۹ و شهادت در ۱۶ اسفند ۱۳۶۳ در منطقه سرپل‌ذهاب؛ همچنین به نماز اول وقت و رفتار او با خانواده اشاره می‌کند.","منبع آرشیوی محلی است؛ برخی جزئیات باید با پرونده بنیاد شهید یا خانواده تطبیق داده شود. املای نام در این صفحه «مولایی» است و نباید با افراد هم‌نام اشتباه شود.","زندگی‌نامه محلی اختصاصی؛ نیازمند تطبیق نهایی"),
            ResearchSource("آرشیو نقطه وصل؛ شهید علی‌اکبر زنجانی","وبلاگ نقطه وصل","۱۱ آبان ۱۳۹۱","آرشیو محلی","https://yaransaleh.blogfa.com/category/13","این صفحه شهید علی‌اکبر زنجانی را از شهدای مهاجران معرفی می‌کند و تاریخ تولد ۲ بهمن ۱۳۴۳ و شهادت ۲۸ بهمن ۱۳۶۳ در بوکان را ثبت کرده است.","تاریخ‌ها با زندگی‌نامه‌های دیگر اختلاف دارند؛ این صفحه فقط به‌عنوان سرنخ محلی ثبت شده و تاریخ قطعی را تعیین نمی‌کند.","سرنخ محلی اختصاصی؛ دارای اختلاف تاریخی"),
            ResearchSource("سامانه شفیق فکه؛ مشخصات شهید اروجعلی آلباد","پایگاه فرهنگی اجتماعی شفیق فکه، شبکه ایثار","آلبوم کد ۱۴۰۳۲۴۰۳۱۴ آ","مشخصات شهید","https://www.gallery.shafighefakeh.ir/index.php/157070","نام پدر علی، تولد ۱ آذر ۱۳۴۶ و شهادت ۱۶ اسفند ۱۳۶۳ را ثبت می‌کند؛ با زندگی‌نامه ارسالی شهید اروجعلی آلباد هم‌خوان است.","سامانه نام خانوادگی را به صورت «الباد» نیز نوشته است؛ تصویر آلبوم برای شناسایی و آرشیو است و در برنامه به‌عنوان عکس پرتره استفاده نمی‌شود.","تطبیق مشخصات با زندگی‌نامه ارسالی")
        )
    }
    val categories = listOf("همه","منبع محلی","زندگی‌نامه","خانواده و خاطرات","سرنخ پژوهشی","آرشیو محلی","خاطرات و تصاویر")
    val filtered = sources.filter { source ->
        (selectedCategory == "همه" || source.category == selectedCategory) &&
            (query.isBlank() || listOf(source.title,source.publisher,source.supports,source.limitation,source.verifiedLevel).any { it.contains(query.trim(),ignoreCase=true) })
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),horizontalAlignment=Alignment.End) {
        Text("کتابخانه و منابع پژوهش",color=navy,fontSize=22.sp,fontWeight=FontWeight.Bold)
        Text("منابع منتشرشده و اسناد ارسالی برای بررسی فهرست و پرونده‌ها؛ هر منبع فقط در محدوده محتوای خودش معتبر است.",color=MaterialTheme.colorScheme.onSurfaceVariant,fontSize=11.sp,lineHeight=19.sp,textAlign=TextAlign.End)
        Spacer(Modifier.height(10.dp))
        SectionCard("اسناد بی‌نام؛ در انتظار شناسایی", unmatchedSubmittedDocuments())
        Spacer(Modifier.height(8.dp))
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
        SectionCard("۱. جست‌وجو و مشاهده پرونده‌ها", "از بخش شهدا نام یا شناسه را جست‌وجو کنید. برچسب‌ها برای محدودکردن فهرست به سرداران شاخص، جاویدالاثرها و طلبه‌های شهید هستند.")
        SectionCard("۲. اعتبار اطلاعات", "فهرست اولیه بر پایه گزارش یادواره تنظیم شده است. هر زندگی‌نامه، تاریخ، تصویر یا نسبت خانوادگی باید جداگانه با منبع معتبر تطبیق شود. موارد ناقص یا اختلافی قطعی معرفی نمی‌شوند.")
        SectionCard("۳. تصاویر و اسناد", "فقط تصاویر و اسنادی منتشر می‌شوند که ارتباط آن‌ها با مهاجران و صاحب اثرشان احراز شده باشد و اجازه لازم برای انتشار وجود داشته باشد. تصویر ناشناس یا ساخته‌شده با هوش مصنوعی به‌عنوان عکس واقعی شهید استفاده نمی‌شود.")
        SectionCard("۴. مشارکت و انتشار", "فرم مشارکت، پیش‌نویس متن و اسناد را روی همین گوشی نگه می‌دارد. برای ارسال، می‌توانید پیام‌رسان ایتا یا روبیکا را باز کنید و پیام را به شماره ۰۹۱۸۵۸۵۸۸۵۳ بفرستید؛ ارسال نهایی را خودتان در پیام‌رسان انجام می‌دهید. هیچ موردی بدون بررسی و تأیید مدیر عمومی نمی‌شود.")
        SectionCard("۵. حریم خصوصی", "نسخه فعلی ترجیحات برنامه را روی همین دستگاه ذخیره می‌کند. حساب کاربری، ارسال اطلاعات به سرور، همگام‌سازی ابری و پشتیبان‌گیری آنلاین هنوز راه‌اندازی نشده‌اند. اطلاعات خصوصی خانواده‌ها نباید بدون رضایت منتشر شود.")
        SectionCard("۶. اعلان‌ها و دانلود", "گزینه‌های اعلان در تنظیمات فعلاً ترجیح شما را ذخیره می‌کنند و ارسال زمان‌بندی‌شده فعال نیست. اجازه اینترنت موبایل نیز فقط ترجیح دانلود آینده را مشخص می‌کند.")
        SectionCard("۷. اصلاح خطا و ارتباط", "اگر نام، تصویر یا سندی نیازمند اصلاح است، مدرک و توضیح را از طریق ایتا یا روبیکا به شماره ۰۹۱۸۵۸۵۸۸۵۳ ارسال کنید. لطفاً برای هر ادعا منبع یا توضیح قابل بررسی نیز بفرستید.")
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
