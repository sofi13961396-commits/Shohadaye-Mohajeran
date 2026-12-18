package ir.mohajeran.shohada

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class WarHistoryCategory(
    val title: String,
    val subtitle: String,
    val detail: String
)

private data class VerifiedWarMilestone(
    val date: String,
    val title: String,
    val summary: String,
    val source: String,
    val sourceUrl: String
)

private val verifiedWarMilestones = listOf(
    VerifiedWarMilestone(
        "۳۱ شهریور ۱۳۵۹",
        "آغاز جنگ ایران و عراق",
        "دانشنامه آزاد پارسی ویکیجو آغاز جنگ را با تهاجم سراسری عراق به خاک ایران در ۳۱ شهریور ۱۳۵۹ ثبت کرده است.",
        "دانشنامه آزاد پارسی ویکیجو، مدخل جنگ ایران و عراق",
        "https://wikijoo.ir/index.php/جنگ_ایران_و_عراق"
    ),
    VerifiedWarMilestone(
        "۶ مهر ۱۳۵۹",
        "قطعنامه ۴۷۹ شورای امنیت",
        "قطعنامه ۴۷۹ در ۶ مهر ۱۳۵۹ تصویب شد؛ در آن از ایران و عراق خواسته شد از ادامه توسل به زور خودداری کنند.",
        "مؤسسه تنظیم و نشر آثار امام خمینی؛ بررسی قطعنامه‌های شورای امنیت",
        "https://isf.icpikw.ir/fa/c3_2594/کلمات-قصار/سیره-عملی-امام-در-مواجهه-با-قطعنامه-598"
    ),
    VerifiedWarMilestone(
        "۲ فروردین ۱۳۶۱",
        "آغاز عملیات فتح‌المبین",
        "پایگاه آموزشی خاکریز، منطقه عملیات فتح‌المبین را غرب شوش و دزفول و تاریخ آغاز آن را ۲ فروردین ۱۳۶۱ ثبت کرده است.",
        "پایگاه آموزشی خاکریز، پرونده عملیات فتح‌المبین",
        "https://khakriz.roshd.ir/Operations/View/tabid/141/ArticleId/113/.html"
    ),
    VerifiedWarMilestone(
        "۳ خرداد ۱۳۶۱",
        "آزادسازی خرمشهر",
        "خبرگزاری تسنیم گزارش می‌دهد که خرمشهر در سوم خرداد ۱۳۶۱، در جریان عملیات بیت‌المقدس آزاد شد.",
        "خبرگزاری تسنیم، گزارش آزادسازی خرمشهر",
        "https://www.tasnimnews.ir/fa/news/1400/03/03/2508558/آنچه-باید-در-خصوص-آزادسازی-خرمشهر-بدانیم-موشن-گرافی/amp"
    ),
    VerifiedWarMilestone(
        "بهمن ۱۳۶۴",
        "عملیات والفجر ۸",
        "عملیات والفجر ۸ در ساعت ۲۲:۱۰ روز ۲۰ بهمن ۱۳۶۴ در محور فاو آغاز شد.",
        "خبرگزاری تسنیم؛ گزارش عملیات والفجر ۸",
        "https://www.tasnimnews.ir/fa/news/1392/11/20/277963/والفجر-8-یکی-از-موفق-ترین-عملیات-های-جنگی-ایران-بود/amp"
    ),
    VerifiedWarMilestone(
        "۲۹ تیر ۱۳۶۶",
        "تصویب قطعنامه ۵۹۸",
        "قطعنامه ۵۹۸ در ۲۹ تیر ۱۳۶۶ در شورای امنیت تصویب شد.",
        "مؤسسه تنظیم و نشر آثار امام خمینی؛ روند تصویب قطعنامه ۵۹۸",
        "https://isf.icpikw.ir/fa/c3_2594/کلمات-قصار/سیره-عملی-امام-در-مواجهه-با-قطعنامه-598"
    ),
    VerifiedWarMilestone(
        "۲۷ تیر ۱۳۶۷",
        "اعلام پذیرش قطعنامه ۵۹۸ از سوی ایران",
        "رئیس‌جمهور وقت ایران در ۲۷ تیر ۱۳۶۷ طی نامه‌ای به دبیرکل سازمان ملل، پذیرش رسمی قطعنامه ۵۹۸ را اعلام کرد.",
        "مؤسسه تنظیم و نشر آثار امام خمینی؛ نامه پذیرش قطعنامه",
        "https://isf.icpikw.ir/fa/c3_3279/پیشنهاد-سردبیر/سیره-عملی-امام-در-مواجهه-با-قطعنامه-598"
    ),
    VerifiedWarMilestone(
        "۲۹ مرداد ۱۳۶۷",
        "برقراری آتش‌بس",
        "بر پایه دانشنامه آزاد پارسی ویکیجو، آتش‌بس رسمی در ۲۹ مرداد ۱۳۶۷ برقرار شد و نیروهای حافظ صلح سازمان ملل میان دو کشور مستقر شدند.",
        "دانشنامه آزاد پارسی ویکیجو، مدخل جنگ ایران و عراق",
        "https://wikijoo.ir/index.php/جنگ_ایران_و_عراق"
    )
)

@Composable
fun WarHistoryPage(navy: Color, gold: Color) {
    val uriHandler = LocalUriHandler.current
    val categories = listOf(
        WarHistoryCategory("گاه‌شمار جنگ", "رویدادها بر پایه دوره‌های زمانی", "از پیش‌زمینه‌ها و آغاز جنگ تا آتش‌بس، تبادل اسرا، پیامدها و بازسازی؛ هر رویداد پس از ثبت تاریخ و منبع معتبر منتشر می‌شود."),
        WarHistoryCategory("عملیات‌های زمینی", "پرونده عملیات‌ها و مراحل آن‌ها", "برای هر عملیات، نام، تاریخ، منطقه، هدف، شرح کلی، نتیجه، پیامدها و منابع ثبت خواهد شد. اطلاعات تأییدنشده فعلاً منتشر نمی‌شود."),
        WarHistoryCategory("عملیات‌های هوایی و دریایی", "رویدادهای هوایی، دریایی و پشتیبانی", "اسناد و روایت‌های این حوزه با تفکیک تاریخ، محدوده جغرافیایی و منبع گردآوری می‌شوند."),
        WarHistoryCategory("جبهه‌ها و مناطق عملیاتی", "جنوب، غرب، شمال‌غرب و مناطق پشتیبانی", "پرونده هر منطقه شامل معرفی جغرافیایی، رویدادهای مرتبط، اسناد و پیوندهای مستند با افراد خواهد بود."),
        WarHistoryCategory("زندگی مردم در دوران جنگ", "شهرها، خانواده‌ها و پشتیبانی مردمی", "روایت زندگی روزمره، مهاجرت، امداد، پشتیبانی و آثار جنگ بر مردم با ذکر راوی و منبع ثبت می‌شود."),
        WarHistoryCategory("اسارت، مفقودان و آزادگان", "اسناد و روایت‌های مرتبط", "اطلاعات اشخاص و رویدادها فقط پس از تطبیق هویت و مستندات معتبر وارد آرشیو می‌شود."),
        WarHistoryCategory("شخصیت‌ها و یگان‌ها", "افراد، یگان‌ها و نقش‌های تاریخی", "معرفی افراد و یگان‌ها بر پایه منابع قابل ارزیابی و با ثبت اختلاف روایت‌ها."),
        WarHistoryCategory("دیپلماسی و پیامدهای جنگ", "آتش‌بس، تبادل اسرا و بازسازی", "رویدادهای سیاسی و پیامدهای انسانی و عمرانی با ارجاع به اسناد تاریخی ثبت خواهند شد."),
        WarHistoryCategory("پیوند تاریخ جنگ با مهاجران", "مدارک مرتبط با شهدای مهاجران", "این بخش فقط ارتباط‌های قابل اثبات میان اشخاص، خانواده‌ها و رویدادهای جنگ با مهاجران را نمایش می‌دهد.")
    )
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<WarHistoryCategory?>(null) }
    BackHandler(enabled = selected != null) { selected = null }
    val filtered = categories.filter {
        it.title.contains(query.trim(), true) || it.subtitle.contains(query.trim(), true)
    }

    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).padding(16.dp),
        horizontalAlignment = Alignment.End
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF123B2D)),
            elevation = CardDefaults.cardElevation(defaultElevation = 5.dp)
        ) {
            Column(
                Modifier.fillMaxWidth().background(
                    Brush.linearGradient(listOf(Color(0xFF123B2D), Color(0xFF1D6045), Color(0xFF123B2D)))
                ).padding(20.dp),
                horizontalAlignment = Alignment.End
            ) {
                Text("گنجینه تاریخ و ایثار", color = gold, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("دانشنامه دفاع مقدس", color = Color.White, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold)
                Text("روایت مستند جنگ هشت‌ساله؛ از آغاز تا آتش‌بس", color = Color.White.copy(alpha = .88f), fontSize = 11.sp)
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("تاریخ | اسناد | عملیات‌ها", color = gold, fontSize = 10.sp)
                    Spacer(Modifier.weight(1f))
                    Icon(Icons.Default.AccountBalance, contentDescription = null, tint = gold, modifier = Modifier.size(28.dp))
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(14.dp)) {
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.Top) {
                Icon(Icons.Default.Info, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.width(8.dp))
                Text(
                    "این بخش در حال گردآوری و بررسی منابع است. کارت‌ها ساختار دانشنامه را نشان می‌دهند، نه فهرست کامل یا تأییدشده رویدادها و عملیات‌ها.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 20.sp, textAlign = TextAlign.Right
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        if (selected == null) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text("جست‌وجو در دسته‌بندی‌ها") },
                trailingIcon = { Icon(Icons.Default.Search, contentDescription = null) }
            )
            Spacer(Modifier.height(10.dp))
            Text("موضوعات دانشنامه", color = navy, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Text("گاه‌شمار مستند اولیه", color = navy, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("تاریخ رویدادها به تقویم هجری شمسی نمایش داده شده‌اند.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
                    Spacer(Modifier.height(6.dp))
                }
                items(verifiedWarMilestones) { event ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(13.dp)
                    ) {
                        Column(Modifier.fillMaxWidth().padding(12.dp), horizontalAlignment = Alignment.End) {
                            Text(event.date, color = gold, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            Text(event.title, color = navy, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            Text(event.summary, color = MaterialTheme.colorScheme.onSurface, fontSize = 11.sp, lineHeight = 19.sp, textAlign = TextAlign.Right)
                            Spacer(Modifier.height(5.dp))
                            Text("منبع: ${event.source}  ↗", color = MaterialTheme.colorScheme.primary, fontSize = 9.sp, textAlign = TextAlign.Right, modifier = Modifier.clickable { uriHandler.openUri(event.sourceUrl) })
                        }
                    }
                }
                item {
                    Spacer(Modifier.height(4.dp))
                    Text("دسته‌بندی‌های دانشنامه", color = navy, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                }
                items(filtered) { item ->
                    Row(
                        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface, RoundedCornerShape(14.dp))
                            .clickable { selected = item }.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.ChevronLeft, contentDescription = null, tint = gold)
                        Spacer(Modifier.weight(1f))
                        Column(horizontalAlignment = Alignment.End) {
                            Text(item.title, color = navy, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            Text(item.subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
                            Text("در حال گردآوری منابع", color = MaterialTheme.colorScheme.secondary, fontSize = 10.sp)
                        }
                        Spacer(Modifier.width(10.dp))
                        Icon(Icons.Default.MenuBook, contentDescription = null, tint = navy)
                    }
                }
                if (filtered.isEmpty()) {
                    item {
                        Text("موضوعی با این عبارت پیدا نشد.", color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.fillMaxWidth().padding(20.dp), textAlign = TextAlign.Center)
                    }
                }
            }
        } else {
            Text("بازگشت به دسته‌بندی‌ها", color = navy, modifier = Modifier.clickable { selected = null }.padding(vertical = 8.dp))
            Spacer(Modifier.height(10.dp))
            Text(selected!!.title, color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), shape = RoundedCornerShape(16.dp)) {
                Column(Modifier.fillMaxWidth().padding(16.dp), horizontalAlignment = Alignment.End) {
                    Text(selected!!.subtitle, color = gold, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(10.dp))
                    Text(selected!!.detail, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 24.sp, textAlign = TextAlign.Right)
                    Spacer(Modifier.height(14.dp))
                    HorizontalDivider()
                    Spacer(Modifier.height(10.dp))
                    Text("وضعیت محتوا: در حال گردآوری منابع", color = MaterialTheme.colorScheme.secondary, fontSize = 11.sp)
                    Text("پس از دریافت اسناد، منبع هر مطلب، تاریخ بررسی و وضعیت اعتبار در همین پرونده نمایش داده می‌شود.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 20.sp, textAlign = TextAlign.Right)
                }
            }
        }
    }
}
