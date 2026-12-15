package ir.mohajeran.shohada

import android.os.Build
import androidx.annotation.RequiresApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.icu.util.Calendar
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale


private fun String.toPersianDigits(): String = map { char -> if (char.isDigit()) "۰۱۲۳۴۵۶۷۸۹"[char.digitToInt()] else char }.joinToString("")

private data class ApprovedOccasionDate(
    val date: String,
    val title: String,
    val shortText: String,
    val source: String
)

// فقط تاریخ‌هایی که مدیر با تقویم مرجع تطبیق داده باشد در این فهرست قرار می‌گیرند.
private val approvedOccasionDates = emptyList<ApprovedOccasionDate>()

@Composable
fun TodayApprovedOccasionBanner(navy: Color, gold: Color, onOpenCalendar: () -> Unit) {
    val today = remember {
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
    }
    val occasion = approvedOccasionDates.firstOrNull { it.date == today }
    if (occasion != null) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primary)
        ) {
            Column(
                Modifier.fillMaxWidth().padding(16.dp),
                horizontalAlignment = Alignment.End
            ) {
                Text("مناسبت امروز", color = MaterialTheme.colorScheme.onPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(5.dp))
                Text(occasion.title, color = MaterialTheme.colorScheme.onPrimary, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Text(occasion.shortText, color = MaterialTheme.colorScheme.onPrimary.copy(alpha = .9f), fontSize = 12.sp)
                Text("منبع: ${occasion.source}", color = MaterialTheme.colorScheme.onPrimary, fontSize = 10.sp)
                Spacer(Modifier.height(8.dp))
                TextButton(onClick = onOpenCalendar) {
                    Text("مشاهده تقویم و جزئیات", color = MaterialTheme.colorScheme.onPrimary)
                }
            }
        }
    } else {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(13.dp), horizontalAlignment = Alignment.End) {
                Text("مناسبت امروز", color = navy, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text("هنوز تاریخ مناسبت‌ها برای سال جاری با تقویم مرجع تطبیق و تأیید نشده است.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, textAlign = TextAlign.End)
                TextButton(onClick = onOpenCalendar) { Text("مشاهده تقویم", color = navy) }
            }
        }
    }
}

private data class OccasionInfo(
    val title: String,
    val lunarDate: String,
    val description: String,
    val category: String = "مذهبی"
)

private val occasionCatalog = listOf(
    OccasionInfo("آغاز ماه محرم", "۱ محرم", "آغاز سال قمری و ماه محرم؛ ماهی با جایگاه ویژه در تاریخ اسلام."),
    OccasionInfo("عاشورای حسینی", "۱۰ محرم", "روز یادبود شهادت امام حسین (ع) و یاران ایشان."),
    OccasionInfo("اربعین حسینی", "۲۰ صفر", "چهلمین روز شهادت امام حسین (ع)."),
    OccasionInfo("میلاد پیامبر اکرم (ص) و امام صادق (ع)", "۱۷ ربیع‌الاول", "روز ولادت پیامبر اسلام (ص) و امام جعفر صادق (ع) در تقویم مشهور شیعی."),
    OccasionInfo("ولادت امام علی (ع)", "۱۳ رجب", "سالروز ولادت امیرالمؤمنین علی (ع)."),
    OccasionInfo("مبعث پیامبر اکرم (ص)", "۲۷ رجب", "یادبود آغاز رسالت پیامبر اسلام (ص)."),
    OccasionInfo("ولادت امام مهدی (عج)", "۱۵ شعبان", "سالروز ولادت حضرت ولی‌عصر (عج)."),
    OccasionInfo("شهادت امام علی (ع)", "۲۱ رمضان", "سالروز شهادت امیرالمؤمنین علی (ع)."),
    OccasionInfo("عید سعید فطر", "۱ شوال", "آغاز ماه شوال و عید پایان ماه مبارک رمضان."),
    OccasionInfo("عید قربان", "۱۰ ذی‌الحجه", "عید قربانی و از مناسبت‌های بزرگ اسلامی."),
    OccasionInfo("عید غدیر خم", "۱۸ ذی‌الحجه", "یادبود واقعه غدیر و اعلام ولایت امام علی (ع).")
)

@Composable
fun OccasionsCalendarPage(navy: Color, gold: Color) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        PersianOccasionsCalendarPage(navy, gold)
    } else {
        Column(Modifier.fillMaxSize().padding(18.dp), horizontalAlignment = Alignment.End) {
            Text("تقویم مناسبت‌ها", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
            Text("برای نمایش تقویم شمسی، اندروید ۷ یا بالاتر لازم است.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
            occasionCatalog.forEach { item ->
                Text("${item.title} — ${item.lunarDate}", color = navy, modifier = Modifier.padding(vertical = 6.dp))
            }
        }
    }
}

@RequiresApi(Build.VERSION_CODES.N)
@Composable
private fun PersianOccasionsCalendarPage(navy: Color, gold: Color) {
    var monthOffset by remember { mutableIntStateOf(0) }
    val monthCalendar = remember(monthOffset) {
        Calendar.getInstance(Locale.forLanguageTag("fa-IR-u-ca-persian")).apply {
            set(Calendar.DAY_OF_MONTH, 1)
            add(Calendar.MONTH, monthOffset)
        }
    }
    val year = monthCalendar.get(Calendar.YEAR)
    val month = monthCalendar.get(Calendar.MONTH)
    val today = Calendar.getInstance(Locale.forLanguageTag("fa-IR-u-ca-persian"))
    val isCurrentMonth = monthOffset == 0
    val currentDay = today.get(Calendar.DAY_OF_MONTH)
    var selectedDay by remember(monthOffset) { mutableIntStateOf(if (monthOffset == 0) currentDay else 1) }
    val firstWeekday = monthCalendar.get(Calendar.DAY_OF_WEEK) % 7
    val daysInMonth = monthCalendar.getActualMaximum(Calendar.DAY_OF_MONTH)
    val monthNames = listOf("فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند")
    val weekDays = listOf("ش", "ی", "د", "س", "چ", "پ", "ج")
    val cream = MaterialTheme.colorScheme.background

    Column(
        Modifier.fillMaxSize().background(cream).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Text("تقویم مناسبت‌ها", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("تقویم شمسی و مناسبت‌های مذهبی و یادبودها", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        Spacer(Modifier.height(14.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = { monthOffset-- }) {
                        Icon(Icons.Default.ChevronLeft, contentDescription = "ماه قبل", tint = navy)
                    }
                    Spacer(Modifier.weight(1f))
                    Text("${monthNames[month]} ${year.toString().toPersianDigits()}", color = navy, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.weight(1f))
                    IconButton(onClick = { monthOffset++ }) {
                        Icon(Icons.Default.ChevronRight, contentDescription = "ماه بعد", tint = navy)
                    }
                }
                Row(Modifier.fillMaxWidth()) {
                    weekDays.forEach { day ->
                        Text(day, modifier = Modifier.weight(1f), textAlign = TextAlign.Center, color = gold, fontWeight = FontWeight.Bold)
                    }
                }
                Spacer(Modifier.height(8.dp))
                val cells = firstWeekday + daysInMonth
                val rows = (cells + 6) / 7
                repeat(rows) { row ->
                    Row(Modifier.fillMaxWidth()) {
                        repeat(7) { col ->
                            val dayNumber = row * 7 + col - firstWeekday + 1
                            Box(
                                Modifier.weight(1f).aspectRatio(1f).padding(2.dp)
                                    .background(
                                        if (dayNumber == selectedDay) MaterialTheme.colorScheme.primary else Color.Transparent,
                                        RoundedCornerShape(10.dp)
                                    )
                                    .clickable(enabled = dayNumber in 1..daysInMonth) { selectedDay = dayNumber },
                                contentAlignment = Alignment.Center
                            ) {
                                if (dayNumber in 1..daysInMonth) {
                                    Text(
                                        dayNumber.toString().toPersianDigits(),
                                        color = if (dayNumber == selectedDay) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                        fontWeight = if (dayNumber == selectedDay) FontWeight.Bold else FontWeight.Normal
                                    )
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text("روز انتخاب‌شده: ${selectedDay.toString().toPersianDigits()} ${monthNames[month]} ${year.toString().toPersianDigits()}", color = navy, fontSize = 11.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
                Text("برای مناسبت‌های قمری، تاریخ شمسی هر سال باید جداگانه با تقویم مرجع تطبیق داده شود؛ انتخاب روز به‌تنهایی به معنی وجود مناسبت نیست.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp, lineHeight = 18.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
            }
        }

        Spacer(Modifier.height(16.dp))
        Text("مناسبت‌های مذهبی", color = navy, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        occasionCatalog.forEach { item ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(13.dp), horizontalAlignment = Alignment.End) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Surface(color = gold.copy(alpha = .16f), shape = RoundedCornerShape(20.dp)) {
                            Text(item.lunarDate, color = MaterialTheme.colorScheme.onSurface, fontSize = 10.sp, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp))
                        }
                        Spacer(Modifier.weight(1f))
                        Text(item.title, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 14.sp, textAlign = TextAlign.End)
                    }
                    Spacer(Modifier.height(5.dp))
                    Text(item.description, color = MaterialTheme.colorScheme.onSurface, fontSize = 11.sp, lineHeight = 19.sp, textAlign = TextAlign.Right)
                }
            }
        }
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(12.dp)) {
            Text(
                "تاریخ‌های قمری این فهرست، تاریخ‌های مشهور مناسبت‌ها هستند. برای نمایش خودکار مناسبت در بالای صفحه اول، تاریخ هر سال باید با تقویم مرجع منتخب تطبیق داده و توسط مدیر تأیید شود.",
                color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 20.sp,
                modifier = Modifier.fillMaxWidth().padding(12.dp), textAlign = TextAlign.Right
            )
        }
    }
}
