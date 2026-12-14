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
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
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
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<Martyr?>(null) }
    val navy = Color(0xFF142638)
    val gold = Color(0xFFC6A45B)
    val cream = Color(0xFFF7F4EC)
    MaterialTheme(colorScheme = lightColorScheme(primary = navy, secondary = gold, background = cream, surface = Color.White)) {
        if (selected != null) {
            Column(Modifier.fillMaxSize().background(cream).padding(20.dp), horizontalAlignment = Alignment.End) {
                Text("بازگشت به فهرست", color = navy, modifier = Modifier.clickable { selected = null }.padding(8.dp))
                Spacer(Modifier.height(24.dp))
                Text(selected!!.name, fontSize = 27.sp, fontWeight = FontWeight.Bold, color = navy)
                Text(selected!!.id, color = gold)
                Spacer(Modifier.height(18.dp))
                Text("پرونده شهید", fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                Text("اطلاعات زندگی‌نامه، تصاویر و اسناد این پرونده پس از بررسی منابع و تأیید ارتباط با مهاجران منتشر خواهد شد.", textAlign = TextAlign.Right, lineHeight = 27.sp)
                Spacer(Modifier.height(14.dp))
                Text("وضعیت: نیازمند تکمیل مستندات", color = Color(0xFF8A6428))
            }
        } else {
            Column(Modifier.fillMaxSize().background(cream)) {
                Column(Modifier.fillMaxWidth().background(navy).padding(22.dp), horizontalAlignment = Alignment.End) {
                    Text("یادمان و آرشیو دیجیتال", color = gold, fontSize = 13.sp)
                    Text("شهدای مهاجران", color = Color.White, fontSize = 30.sp, fontWeight = FontWeight.Bold)
                    Text("همدان | گنجینه‌ای برای نسل‌های آینده", color = Color(0xFFE5DFD2), fontSize = 13.sp)
                }
                Column(Modifier.padding(16.dp)) {
                    Text("فهرست ۵۸ شهید", color = navy, fontSize = 21.sp, fontWeight = FontWeight.Bold, modifier = Modifier.align(Alignment.End))
                    Spacer(Modifier.height(12.dp))
                    Box(Modifier.fillMaxWidth().background(Color.White, RoundedCornerShape(14.dp)).padding(14.dp)) {
                        if (query.isEmpty()) Text("جست‌وجوی نام شهید...", color = Color.Gray)
                        BasicTextField(query, { query = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                            textStyle = LocalTextStyle.current.copy(textAlign = TextAlign.Right, color = navy))
                    }
                    Spacer(Modifier.height(12.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(martyrs.filter { it.name.contains(query.trim(), true) || it.id.contains(query.trim(), true) }) { martyr ->
                            Row(Modifier.fillMaxWidth().background(Color.White, RoundedCornerShape(12.dp))
                                .clickable { selected = martyr }.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text("‹", color = gold, fontSize = 24.sp)
                                Spacer(Modifier.weight(1f))
                                Column(horizontalAlignment = Alignment.End) {
                                    Text(martyr.name, color = navy, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
                                    Text(martyr.id + if (martyr.tags.isNotEmpty()) " • " + martyr.tags.joinToString("، ") else "",
                                        color = Color.Gray, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
