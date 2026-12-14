package ir.mohajeran.shohada

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class Martyr(val id: String, val name: String, val tags: List<String> = emptyList())

private val names = listOf(
"سید جواد موسوی","علی‌اکبر زنجانی","حسن صوفی","محمدتقی ترکمنی","محمد الوندی",
"قربانعلی عظیمی","غلامعلی سلیمانی","کمندعلی سلیمانی","حسین براتی","نصرت‌الله حسنی",
"نباتعلی مولایی","جعفر حیدری","بیرامعلی حیدری","محسن خلجی","پرویز الهی",
"احمد رشیدی","احمد میرزایی","غدیر جمشیدی","غلام سلیمانی","قندعلی خلج",
"قاسم عیوضی","علیرضا باقری","حسن سلیمانی","یدالله زارعی","رمضان بهرامی",
"رمضان نجاری","صفر سلطانی","فرضعلی زارعی","فضل‌علی نجاری","رضا سلیمانی",
"رجبعلی صوفیم","حیدر احمدی","صفر مغول","رمضان یقینی","علی اسماعیلی",
"صفر شفیعی","علی مولایی","صفدر اسماعیلی","شمس‌الله امینی","شعبان شعبانی",
"اروجعلی آلباد","علی باقری","ماشاالله ملایی","محمد صفری","محمد عظیمی",
"مجید جمعه","عشقعلی ابراهیمی","عشقعلی صادقی","عزت‌الله فرهادی","محمدصادق ترکمنی",
"محمد بختیاری","محمود حیدری","مرتضی بختیاری","مصطفی قنبری","نایب‌علی زارعی",
"مهدی زارعی","مسلم ملایی","مهدی جمعه"
)
private val martyrs = names.mapIndexed { i, name ->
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
    var page by remember { mutableStateOf("خانه") }
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<Martyr?>(null) }
    val navy = Color(0xFF142638)
    val gold = Color(0xFFC6A45B)
    val cream = Color(0xFFF7F4EC)
    val pages = listOf("خانه", "شهدا", "ختم قرآن", "گالری", "اسناد", "درباره")
    val icons = listOf(Icons.Default.Home, Icons.Default.Groups, Icons.Default.MenuBook, Icons.Default.PhotoLibrary, Icons.Default.Description, Icons.Default.Info)

    MaterialTheme(colorScheme = lightColorScheme(primary = navy, secondary = gold, background = cream, surface = Color.White)) {
        if (selected != null) {
            Column(Modifier.fillMaxSize().background(cream).verticalScroll(rememberScrollState()).padding(20.dp), horizontalAlignment = Alignment.End) {
                Text("بازگشت به فهرست", color = navy, modifier = Modifier.clickable { selected = null }.padding(8.dp))
                Spacer(Modifier.height(20.dp))
                Text(selected!!.name, fontSize = 27.sp, fontWeight = FontWeight.Bold, color = navy)
                Text(selected!!.id, color = gold)
                selected!!.tags.forEach { Text(it, color = navy, fontSize = 12.sp) }
                when (selected!!.name) {
                    "مهدی جمعه" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مجید جمعه ثبت شده است.")
                    "مجید جمعه" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مهدی جمعه ثبت شده است.")
                    "یدالله زارعی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با مهدی زارعی ثبت شده است.")
                    "مهدی زارعی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با یدالله زارعی ثبت شده است.")
                    "علی اسماعیلی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با صفدر اسماعیلی ثبت شده است.")
                    "صفدر اسماعیلی" -> SectionCard("پیوند خانوادگی", "در فهرست اولیه، در گروه خانواده‌های دارای دو شهید همراه با علی اسماعیلی ثبت شده است.")
                }
                Spacer(Modifier.height(18.dp))
                Text("پرونده شهید", fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                SectionCard("وضعیت مستندات", "این پرونده در نسخه فعلی اولیه است؛ اطلاعاتی که منبع و تطبیق کافی نداشته باشند قطعی نمایش داده نمی‌شوند.")
                SectionCard("زندگی‌نامه", "شرح زندگی و سوابق پس از بررسی منابع معتبر تکمیل می‌شود.")
                SectionCard("وصیت‌نامه و خاطرات", "اسناد و روایت‌ها پس از تطبیق با صاحب اثر و منبع افزوده می‌شوند.")
                SectionCard("تصاویر", "فقط تصاویر تأییدشده مربوط به مهاجران در این بخش قرار می‌گیرند.")
                Spacer(Modifier.height(10.dp))
                Text("وضعیت پرونده: در حال تکمیل مستندات", color = Color(0xFF8A6428))
            }
        } else {
            Scaffold(
                containerColor = cream,
                bottomBar = {
                    NavigationBar(containerColor = Color.White) {
                        pages.forEachIndexed { index, label ->
                            NavigationBarItem(
                                selected = page == label,
                                onClick = { page = label; query = "" },
                                icon = { Icon(icons[index], contentDescription = label) },
                                label = { Text(label, fontSize = 10.sp) }
                            )
                        }
                    }
                }
            ) { padding ->
                Column(Modifier.fillMaxSize().padding(padding)) {
                    Header(navy, gold)
                    when (page) {
                        "خانه" -> HomePage(navy, gold, cream, onNavigate = { page = it })
                        "شهدا" -> MartyrsPage(navy, query, onQuery = { query = it }, onSelect = { selected = it })
                        "ختم قرآن" -> QuranKhatmPage(navy, gold)
                        "گالری" -> GalleryPage(navy, gold)
                        "اسناد" -> DocumentsPage(navy, gold)
                        else -> AboutPage(navy, gold)
                    }
                }
            }
        }
    }
}

@Composable
private fun Header(navy: Color, gold: Color) {
    Column(Modifier.fillMaxWidth().background(navy).padding(horizontal = 20.dp, vertical = 22.dp), horizontalAlignment = Alignment.End) {
        Text("یادمان و آرشیو دیجیتال", color = gold, fontSize = 12.sp)
        Text("شهدای مهاجران", color = Color.White, fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Text("همدان | گنجینه‌ای برای نسل‌های آینده", color = Color(0xFFE5DFD2), fontSize = 12.sp)
    }
}

@Composable
private fun HomePage(navy: Color, gold: Color, cream: Color, onNavigate: (String) -> Unit) {
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Column(Modifier.fillMaxWidth().background(navy, RoundedCornerShape(18.dp)).padding(18.dp), horizontalAlignment = Alignment.End) {
                Text("به یاد ۵۸ شهید مهاجران", color = gold, fontSize = 13.sp)
                Text("روایت زندگی، ایثار و خاطره", color = Color.White, fontSize = 21.sp, fontWeight = FontWeight.Bold)
                Text("یک آرشیو محلی، مستند و ماندگار برای نسل‌های آینده", color = Color.White.copy(alpha = .8f), fontSize = 12.sp)
                Spacer(Modifier.height(12.dp))
                Button(onClick = { onNavigate("شهدا") }, colors = ButtonDefaults.buttonColors(containerColor = gold)) {
                    Text("مشاهده فهرست شهدا", color = navy)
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
        item { MenuCard("گالری تصاویر", "عکس‌های تأییدشده مختص مهاجران", Icons.Default.PhotoLibrary, navy) { onNavigate("گالری") } }
        item { MenuCard("وصیت‌نامه و اسناد", "دست‌نوشته‌ها، مدارک و منابع تاریخی", Icons.Default.Description, navy) { onNavigate("اسناد") } }
        item { MenuCard("خاطرات و روایت‌ها", "گفته‌های خانواده‌ها و همرزمان با ذکر منبع", Icons.Default.MenuBook, navy) { onNavigate("اسناد") } }
        item { MenuCard("خانواده‌های دو شهید", "معرفی سه خانواده دارای دو شهید", Icons.Default.FamilyRestroom, navy) { onNavigate("اسناد") } }
        item { MenuCard("مناطق عملیاتی", "روایت حضور شهدا در جبهه‌ها با اطلاعات مستند", Icons.Default.Map, navy) { onNavigate("اسناد") } }
        item { MenuCard("شهدای گمنام", "یادمان مستقل شهدای گمنام مدفون در مهاجران", Icons.Default.LocalFlorist, navy) { onNavigate("اسناد") } }
        item { MenuCard("کتابخانه و منابع", "کتاب‌ها، خبرها و اسناد پژوهشی", Icons.Default.LibraryBooks, navy) { onNavigate("اسناد") } }
        item { MenuCard("درباره پروژه", "معرفی آرشیو و معیارهای اعتبارسنجی", Icons.Default.Info, navy) { onNavigate("درباره") } }
    }
}

@Composable
private fun StatCard(number: String, label: String, modifier: Modifier, navy: Color) {
    Column(modifier.background(Color.White, RoundedCornerShape(14.dp)).padding(vertical = 14.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(number, color = navy, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(label, color = Color.Gray, fontSize = 10.sp)
    }
}

@Composable
private fun MenuCard(title: String, subtitle: String, icon: androidx.compose.ui.graphics.vector.ImageVector, navy: Color, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().background(Color.White, RoundedCornerShape(14.dp)).clickable { onClick() }.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Default.ChevronLeft, contentDescription = null, tint = Color(0xFFC6A45B))
        Spacer(Modifier.weight(1f))
        Column(horizontalAlignment = Alignment.End) {
            Text(title, color = navy, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Text(subtitle, color = Color.Gray, fontSize = 11.sp)
        }
        Spacer(Modifier.width(12.dp))
        Icon(icon, contentDescription = null, tint = navy, modifier = Modifier.size(26.dp))
    }
}

@Composable
private fun SectionCard(title: String, body: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp).background(Color.White, RoundedCornerShape(12.dp)).padding(14.dp), horizontalAlignment = Alignment.End) {
        Text(title, fontWeight = FontWeight.Bold, color = Color(0xFF142638))
        Text(body, color = Color.Gray, textAlign = TextAlign.Right, fontSize = 12.sp, lineHeight = 21.sp)
    }
}

@Composable
private fun MartyrsPage(navy: Color, query: String, onQuery: (String) -> Unit, onSelect: (Martyr) -> Unit) {
    var activeFilter by remember { mutableStateOf("همه") }
    val filters = listOf("همه", "سردار شاخص", "جاویدالاثر", "طلبه شهید", "خانواده دو شهید")
    val filtered = martyrs.filter { martyr ->
        val matchesQuery = martyr.name.contains(query.trim(), true) || martyr.id.contains(query.trim(), true)
        val matchesTag = activeFilter == "همه" || activeFilter in martyr.tags
        matchesQuery && matchesTag
    }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("فهرست ۵۸ شهید", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(value = query, onValueChange = onQuery, modifier = Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("جست‌وجوی نام یا شناسه شهید") }, trailingIcon = { Icon(Icons.Default.Search, contentDescription = null) })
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
        Text(filtered.size.toString() + " پرونده", color = Color.Gray, fontSize = 11.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Spacer(Modifier.height(6.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(filtered) { martyr ->
                Row(Modifier.fillMaxWidth().background(Color.White, RoundedCornerShape(12.dp)).clickable { onSelect(martyr) }.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.ChevronLeft, contentDescription = null, tint = Color(0xFFC6A45B))
                    Spacer(Modifier.weight(1f))
                    Column(horizontalAlignment = Alignment.End) {
                        Text(martyr.name, color = navy, fontWeight = FontWeight.SemiBold)
                        Text(martyr.id + if (martyr.tags.isNotEmpty()) " • " + martyr.tags.joinToString("، ") else "", color = Color.Gray, fontSize = 10.sp)
                    }
                }
            }
        }
    }
}


@Composable
private fun QuranKhatmPage(navy: Color, gold: Color) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("quran_khatm_local", android.content.Context.MODE_PRIVATE) }
    var reader by remember { mutableStateOf("") }
    var pagesRead by remember { mutableStateOf("") }
    var dedication by remember { mutableStateOf("به نیابت از همه شهدای مهاجران") }
    var totalPages by remember { mutableIntStateOf(prefs.getInt("total_pages", 0)) }
    var records by remember { mutableStateOf(prefs.getString("records", "") ?: "") }
    val khatms = totalPages / 604
    val remainder = totalPages % 604
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), horizontalAlignment = Alignment.End) {
        Text("ختم قرآن کریم", color = navy, fontSize = 23.sp, fontWeight = FontWeight.Bold)
        Text("قرائت هر چند صفحه، هدیه‌ای به روح شهدا", color = Color.Gray, fontSize = 12.sp)
        Spacer(Modifier.height(14.dp))
        SectionCard("نیت و هدف", "هر فرد می‌تواند به اندازه توان خود چند صفحه از قرآن کریم را بخواند و ثواب آن را به نیابت از یک شهید یا همه شهدای مهاجران هدیه کند.")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatCard(khatms.toString(), "ختم کامل ثبت‌شده", Modifier.weight(1f), navy)
            StatCard(totalPages.toString(), "صفحه ثبت‌شده", Modifier.weight(1f), navy)
        }
        Text("پیشرفت ختم بعدی: $remainder از ۶۰۴ صفحه", color = navy, fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End)
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(value = reader, onValueChange = { reader = it }, modifier = Modifier.fillMaxWidth(), singleLine = true, label = { Text("نام قاری (اختیاری)") })
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(value = dedication, onValueChange = { dedication = it }, modifier = Modifier.fillMaxWidth(), singleLine = true, label = { Text("به نیابت از") })
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(value = pagesRead, onValueChange = { pagesRead = it.filter(Char::isDigit) }, modifier = Modifier.fillMaxWidth(), singleLine = true, label = { Text("تعداد صفحات خوانده‌شده") })
        Spacer(Modifier.height(10.dp))
        Button(onClick = {
            val count = pagesRead.toIntOrNull()
            if (count != null && count > 0 && count <= 604) {
                totalPages += count
                val line = "${reader.ifBlank { "قاری گرامی" }} | $count صفحه | ${dedication.ifBlank { "به نیابت از همه شهدا" }}"
                records = listOf(line, records).filter { it.isNotBlank() }.take(30).joinToString("\n")
                prefs.edit().putInt("total_pages", totalPages).putString("records", records).apply()
                pagesRead = ""
            }
        }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = navy)) {
            Text("ثبت صفحات قرائت‌شده", color = Color.White)
        }
        Spacer(Modifier.height(12.dp))
        SectionCard("گزارش مشارکت", if (records.isBlank()) "هنوز قرائتی در این دستگاه ثبت نشده است." else records)
        SectionCard("شفافیت آمار", "در این نسخه، آمار فقط روی همین دستگاه ذخیره می‌شود. برای نمایش آمار کل مشارکت‌کنندگان و ختم مشترک بین همه کاربران، باید پایگاه داده و همگام‌سازی اینترنتی به برنامه متصل شود؛ تا آن زمان آمار سراسری اعلام نمی‌شود.")
        Text("مبنای محاسبه: هر ختم کامل برابر ۶۰۴ صفحه در نظر گرفته شده است.", color = gold, fontSize = 11.sp)
    }
}

@Composable
private fun GalleryPage(navy: Color, gold: Color) {
    Column(Modifier.fillMaxSize().padding(18.dp), horizontalAlignment = Alignment.End) {
        Text("گنجینه تصاویر مهاجران", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(10.dp))
        SectionCard("پرتره شهدا", "پس از دریافت و تأیید عکس‌های اختصاصی شهدا تکمیل می‌شود.")
        SectionCard("رزمندگان و جبهه", "فقط عکس‌هایی که ارتباط آن‌ها با رزمندگان مهاجران احراز شود منتشر می‌شوند.")
        SectionCard("یادواره و گلزار شهدا", "تصاویر مراسم و مزارهای مرتبط با مهاجران.")
        Spacer(Modifier.height(14.dp))
        Text("اصل مهم: هیچ عکس متعلق به شهرهای دیگر یا تصویر عمومی جنگ در این گالری قرار نمی‌گیرد.", color = gold, textAlign = TextAlign.Right, lineHeight = 25.sp)
    }
}

@Composable
private fun DocumentsPage(navy: Color, gold: Color) {
    Column(Modifier.fillMaxSize().padding(18.dp), horizontalAlignment = Alignment.End) {
        Text("اسناد و یادمان‌ها", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(10.dp))
        SectionCard("وصیت‌نامه‌ها", "متن و تصویر اصل وصیت‌نامه‌ها پس از تطبیق هویت و منبع.")
        SectionCard("خاطرات خانواده و همرزمان", "روایت‌ها با نام راوی، نسبت یا سابقه حضور و زمان ثبت.")
        SectionCard("خانواده‌های دو شهید", "مهدی و مجید جمعه؛ یدالله و مهدی زارعی؛ علی و صفدر اسماعیلی.")
        SectionCard("مناطق عملیاتی", "اطلاعات هر منطقه فقط پس از تطبیق با پرونده شهید و منبع معتبر ثبت می‌شود.")
        SectionCard("شهدای گمنام", "بخش جداگانه یادمان شهدای گمنام مدفون در مهاجران؛ خارج از شمار ۵۸ نفر.")
        SectionCard("کتابخانه و منابع", "ارجاع به کتاب‌ها، خبرها، اسناد و موارد اختلافی؛ هر مدرک با منبع ثبت می‌شود.")
    }
}

@Composable
private fun AboutPage(navy: Color, gold: Color) {
    Column(Modifier.fillMaxSize().padding(18.dp), horizontalAlignment = Alignment.End) {
        Text("درباره یادمان شهدای مهاجران", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(12.dp))
        SectionCard("هدف", "حفظ و ارائه مستند زندگی، خاطرات و اسناد شهدای مرتبط با مهاجران همدان.")
        SectionCard("روش اعتبارسنجی", "اطلاعات اختلافی بدون سند قطعی نمی‌شوند؛ منبع و میزان اطمینان هر مدرک ثبت خواهد شد.")
        SectionCard("سیاست تصاویر", "فقط عکس‌های مختص مهاجران و شهدای مرتبط با مهاجران. تصاویر نامشخص تا زمان شناسایی منتشر نمی‌شوند.")
        Text("نسخه اولیه؛ محتوا به‌تدریج با اسناد معتبر تکمیل می‌شود.", color = gold, fontSize = 12.sp)
    }
}
