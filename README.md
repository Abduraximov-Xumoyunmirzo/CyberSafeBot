# 🛡 CyberSafe Bot

Telegram guruhlarini **phishing havolalar, soxta Mini App/inline tugmalar, zararli fayllar va userbot spamidan** avtomatik himoya qiladi. Xavfli xabar topilsa, uni o'chiradi va **kim yuborgani haqida to'liq hisobotni adminga (sizga)** jo'natadi.

## Nimalarni aniqlaydi

| Tur | Misol | Ball |
|---|---|---|
| Qora ro'yxatdagi domen | siz qo'shgan domenlar | 100 |
| Xavfli fayl | `.apk .exe .bat .scr .js .vbs .ps1 .lnk .jar .msi .hta ...` | 100 |
| Qo'sh kengaytma | `rasm.jpg.exe` | +30 |
| RTLO hiylasi (fayl nomida yashirin belgi) | `photo‮gpj.exe` | 80 |
| `tg://login` (akkauntga qurilma ulash) | | 90 |
| Inline tugma: Mini App (web_app) | "Open" tugmasi | 50 |
| Inline tugma: Telegram login | | 60 |
| Soxta Telegram domeni | `telegrarn-login.xyz` | 60 |
| HTML/SVG fayl, makroli hujjat | `.html .svg .docm .xlsm` | 60 |
| Botga/Mini App'ga yo'naltiruvchi havola | `t.me/xxxbot?start=...` | 30 |
| Inline bot (via @bot) + tugma/havola | | 25 |
| Qisqartirilgan havola, IP, punycode, shubhali zona | `bit.ly`, `.xyz`, `xn--` | 10–40 |
| Aldov so'zlari (airdrop, claim, sovg'a, подарок...) | havola bilan birga | 20 |
| Arxiv fayl | `.zip .rar .7z` | 25 |

Ballar **qo'shiladi**; yig'indi chegaradan (standart **50**) oshsa xabar xavfli hisoblanadi.
Yangi **va tahrirlangan** xabarlar tekshiriladi (hujumchilar ko'pincha keyin tahrirlaydi).

## O'rnatish

```bash
python3 -m venv venv && source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env        # keyin .env ni to'ldiring
python bot.py
```

### `.env`
- `BOT_TOKEN`: @BotFather → `/newbot`
- `ADMIN_IDS`: sizning Telegram ID'ingiz (@userinfobot dan oling). Bir nechta bo'lsa vergul bilan.

### Telegram'da majburiy qadamlar
1. **Botga shaxsiy chatda `/start` bosing.** Aks holda u sizga hisobot yubora olmaydi.
2. Botni guruhga qo'shing va **admin** qiling. Kerakli huquqlar:
   - ✅ Xabarlarni o'chirish
   - ✅ A'zolarni cheklash/ban qilish
3. @BotFather → `/mybots` → botingiz → *Bot Settings → Group Privacy* → **Turn off** (admin bo'lsa ham xavfsizlik uchun).

## Hisobot (sizga keladi)

```
🚨 Xavfli xabar aniqlandi
👤 Yuboruvchi: Ism @username (ID)
💬 Guruh: ...
⚖️ Xavf bali: 125
🛠 Amal: o'chirildi + ban
🤖 Inline bot: @xxx_bot
🔗 Havolalar (bosmang): hxxps://evil[.]xyz/...
🔍 Sabablar: ...
[🚫 Ban] [🔇 Mute 24s] [♻️ Qaytarish] [✅ Ishonchli]
```
Havolalar zararsizlantirilgan (`hxxps`, `[.]`), tasodifan bosib yubormaysiz.

## Buyruqlar (shaxsiy chatda, faqat admin)

| Buyruq | Vazifa |
|---|---|
| `/status` | joriy sozlamalar |
| `/stats` | statistika va eng faol spamchilar |
| `/chats` | himoyadagi guruhlar |
| `/action delete\|mute\|ban` | xavfli xabar yuboruvchiga nima qilinsin |
| `/threshold N` | sezgirlik (10–300) |
| `/notify on\|off` | guruhda qisqa ogohlantirish (15 soniyada o'chadi) |
| `/whitelist add\|del\|list [domen yoki @bot]` | ishonchli domen yoki bot |
| `/blacklist add\|del\|list [domen]` | doim bloklanadigan domen |
| `/trust ID`, `/untrust ID` | foydalanuvchini tekshiruvdan chiqarish |
| `/scan matn` | har kim ishlata oladi: matn/havolani tekshirish |

Shubhali xabarni botga **forward** qilsangiz, ham tahlil qilib beradi.

## Muhim eslatmalar

- Guruh **adminlari**, bot egasi va `/trust` qilingan foydalanuvchilar tekshirilmaydi.
- Fayllar **ichi o'qilmaydi**, faqat nomi, kengaytmasi va MIME turi tekshiriladi. Arxiv ichidagi zararli faylni bot ko'rmaydi.
- Bot Telegram Bot API orqali ishlaydi: **boshqa botlar yozgan xabarlarni ko'rmaydi** (Telegram cheklovi). Lekin userbot va "via @bot" xabarlari oddiy foydalanuvchi nomidan keladi, shuning uchun ko'rinadi.
- Noto'g'ri aniqlash bo'lsa: hisobotdagi **✅ Ishonchli** tugmasi, `/whitelist add domen` yoki `/threshold` ni oshiring.
- Doimiy ishlashi uchun serverda `systemd` yoki `docker` ishlating:

```init
# /etc/systemd/system/shieldbot.service
[Unit]
Description=Shield Bot
After=network-online.target

[Service]
WorkingDirectory=/opt/shield_bot
ExecStart=/opt/shield_bot/venv/bin/python bot.py
Restart=always
User=bot

[Install]
WantedBy=multi-user.target
```

## Fayllar
- `bot.py`: Telegram bilan ishlash, buyruqlar, hisobot
- `detector.py`: xavf aniqlash (ball tizimi)
- `db.py`: SQLite (sozlamalar, ro'yxatlar, hodisalar)
- `tests/test_detector.py`: testlar (`python -m pytest tests`)
