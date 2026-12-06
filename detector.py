"""
Xavf aniqlash moduli.

Xabardan belgilar (havola, tugma, fayl, inline bot) ajratib olinadi va
ball tizimi bilan baholanadi. Ball >= threshold bo'lsa xabar xavfli hisoblanadi.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# Ma'lumotnomalar
# --------------------------------------------------------------------------- #

OFFICIAL_DOMAINS = {
    "telegram.org", "t.me", "telegram.me", "telegram.dog",
    "telegra.ph", "telesco.pe", "tdesktop.com",
}

TME_SERVICE_PATHS = {
    "c", "addstickers", "addemoji", "addtheme", "setlanguage", "proxy", "socks",
    "boost", "share", "m", "i", "iv", "login", "contact", "invoice", "giftcode",
    "addlist", "s", "bg", "confirmphone", "joinchat",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at",
    "goo.gl", "ow.ly", "clck.ru", "tiny.cc", "v.gd", "s.id", "rebrand.ly",
    "tr.ee", "shorturl.asia", "qr.ae", "lnkd.in", "buff.ly",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "icu", "cfd", "sbs", "cyou", "monster", "buzz",
    "rest", "gq", "tk", "ml", "ga", "cf", "work", "loan", "zip", "mov",
    "country", "stream", "download", "bid", "win", "vip", "live", "site",
}

# 100 ball: bajariladigan fayllar va skriptlar
DANGEROUS_EXT = {
    "apk", "apkm", "xapk", "exe", "scr", "bat", "cmd", "com", "pif", "msi",
    "msp", "dll", "jar", "js", "jse", "vbs", "vbe", "wsf", "ps1", "psm1",
    "lnk", "hta", "reg", "cpl", "dmg", "pkg", "appimage", "sh", "run",
    "deb", "rpm", "scf", "url", "gadget", "vhd", "vhdx",
}
# 60 ball: brauzerda ochiladigan "phishing" fayllar va makroli hujjatlar
HTML_LIKE_EXT = {"html", "htm", "xhtml", "shtml", "mht", "mhtml", "svg"}
MACRO_EXT = {"docm", "xlsm", "pptm", "iqy", "chm"}
# 25 ball: arxivlar (ichini ko'ra olmaymiz)
ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz", "iso", "img", "cab", "ace"}

DANGEROUS_MIME = {
    "application/vnd.android.package-archive", "application/x-msdownload",
    "application/x-msdos-program", "application/x-dosexec",
    "application/java-archive", "application/x-sh", "application/x-bat",
}

FAKE_DOC_EXT = {"jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "xls",
                "xlsx", "mp4", "mp3", "txt", "heic", "webp"}

SENSITIVE_FILE_WORDS = ("tdata", "session", "wallet", "seed", "keylog", "stealer")

KEYWORDS = re.compile(
    r"(?i)\b(airdrop|giveaway|claim|free\s+premium|premium\s+(?:free|gift)|gift|"
    r"bonus|verify|verification|wallet|usdt|seed\s*phrase|connect\s+wallet|"
    r"sovg['ʻ’`]?a|bepul|tasdiqla\w*|yutuq|yutib|yutuqli|"
    r"подарок|подарки|бесплатн\w*|получить|розыгрыш|выигры\w*|подтверд\w*|заработ\w*)\b"
)
HOST_KEYWORDS = re.compile(
    r"airdrop|claim|giveaway|verify|wallet|gift|premium|bonus|login|auth|"
    r"secure|confirm|promo|reward"
)

URL_RE = re.compile(r"(?i)\b(?:https?://|hxxps?://|tg://)[^\s<>\"']+|\bt\.me/[^\s<>\"']+")
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
BIDI_CHARS = ("\u202e", "\u202d", "\u202b", "\u2066", "\u2067")


# --------------------------------------------------------------------------- #
# Ma'lumot tuzilmalari
# --------------------------------------------------------------------------- #

@dataclass
class Features:
    text: str = ""
    urls: list[str] = field(default_factory=list)
    buttons: list[tuple[str, str, str]] = field(default_factory=list)  # (tur, url, matn)
    via_bot: str | None = None
    files: list[tuple[str, str]] = field(default_factory=list)  # (nom, mime)

    def has_content(self) -> bool:
        return bool(self.text or self.urls or self.buttons or self.files or self.via_bot)


@dataclass
class Verdict:
    score: int
    reasons: list[str]
    urls: list[str]
    files: list[str]
    via_bot: str | None
    threshold: int

    @property
    def dangerous(self) -> bool:
        return self.score >= self.threshold


# --------------------------------------------------------------------------- #
# Yordamchi funksiyalar
# --------------------------------------------------------------------------- #

def clean(text: str) -> str:
    return (text or "").translate(ZERO_WIDTH)


def _tidy_url(u: str) -> str:
    return clean(u).strip().rstrip(".,;:!?)»”'\"")


def host_of(raw: str) -> tuple[str, str]:
    """(host, normallashtirilgan url) qaytaradi."""
    u = _tidy_url(raw)
    if u.lower().startswith("hxxp"):
        u = "http" + u[4:]
    if "://" not in u:
        u = "http://" + u
    try:
        p = urlparse(u)
        host = (p.hostname or "").lower().strip(".")
    except ValueError:
        return "", u
    return host, u


def domain_matches(host: str, domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) or ":" in host


def _is_lookalike(host: str) -> bool:
    if domain_matches(host, OFFICIAL_DOMAINS):
        return False
    flat = host.replace("-", "").replace(".", "")
    return any(k in flat for k in ("telegram", "telegra", "telegrarn", "teleqram",
                                   "tlgrm", "tgram", "telegam"))


# --------------------------------------------------------------------------- #
# URL baholash
# --------------------------------------------------------------------------- #

def score_url(raw: str, whitelist: set[str], blacklist: set[str]) -> list[tuple[int, str]]:
    host, norm = host_of(raw)
    out: list[tuple[int, str]] = []
    if not host:
        return out
    p = urlparse(norm)

    if p.scheme == "tg":
        if host == "login":
            out.append((90, "tg://login: qurilma ulash tokeni (akkauntni egallash)"))
        elif host in ("resolve", "join"):
            pass
        return out

    if domain_matches(host, whitelist):
        return out
    if domain_matches(host, blacklist):
        return [(100, f"Qora ro'yxatdagi domen: {host}")]

    if domain_matches(host, OFFICIAL_DOMAINS):
        segs = [s for s in p.path.split("/") if s]
        first = segs[0].lower() if segs else ""
        if f"@{first}" in whitelist:
            return out
        if first.startswith("+") or first == "joinchat":
            out.append((20, "Guruh/kanal taklif havolasi"))
        elif first in TME_SERVICE_PATHS or not first:
            pass
        elif len(segs) >= 2 and not segs[1].isdigit():
            out.append((30, f"Mini App havolasi: t.me/{segs[0]}/{segs[1]}"))
        elif first.endswith("bot") and p.query:
            out.append((30, f"Botga yo'naltiruvchi deep-link: @{segs[0]}"))
        return out

    if p.username:
        out.append((40, f"Havolada yashirin yo'naltirish (@): {host}"))
    if _is_lookalike(host):
        out.append((60, f"Telegram'ga o'xshatilgan soxta domen: {host}"))
    if domain_matches(host, SHORTENERS):
        out.append((35, f"Qisqartirilgan havola: {host}"))
    if _is_ip(host):
        out.append((40, f"IP manzilli havola: {host}"))
    if "xn--" in host:
        out.append((40, f"Punycode (aldamchi belgilar) domen: {host}"))
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        out.append((25, f"Shubhali domen zonasi: .{tld}"))
    if host.count(".") >= 4:
        out.append((10, f"Haddan ortiq subdomenlar: {host}"))
    tail = (host + p.path + "?" + p.query).lower()
    if HOST_KEYWORDS.search(tail):
        out.append((15, "Havolada shubhali so'z (claim/verify/gift/...)"))
    return out


# --------------------------------------------------------------------------- #
# Fayl baholash
# --------------------------------------------------------------------------- #

def score_file(name: str, mime: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    raw = name or ""
    low = raw.lower().strip()
    mime = (mime or "").lower()
    ext = low.rsplit(".", 1)[-1].strip() if "." in low else ""
    parts = low.split(".")

    if any(c in raw for c in BIDI_CHARS):
        out.append((80, f"Fayl nomida yashirin yo'nalish belgisi (RTLO): {name!r}"))
    if ext in DANGEROUS_EXT:
        out.append((100, f"Xavfli fayl turi: .{ext} ({name})"))
        if len(parts) >= 3 and parts[-2] in FAKE_DOC_EXT:
            out.append((30, f"Qo'sh kengaytma (soxta hujjat): {name}"))
    elif ext in HTML_LIKE_EXT:
        out.append((60, f"Brauzerda ochiladigan fayl (phishing ehtimoli): .{ext}"))
    elif ext in MACRO_EXT:
        out.append((60, f"Makroli/ishga tushuvchi hujjat: .{ext}"))
    elif ext in ARCHIVE_EXT:
        out.append((25, f"Arxiv fayl (ichi tekshirilmaydi): .{ext}"))
    if mime in DANGEROUS_MIME and ext not in DANGEROUS_EXT:
        out.append((100, f"Xavfli MIME turi: {mime}"))
    elif mime == "text/html" and ext not in HTML_LIKE_EXT:
        out.append((60, "HTML fayl (MIME bo'yicha)"))
    if any(w in low for w in SENSITIVE_FILE_WORDS):
        out.append((40, f"Fayl nomi shubhali (tdata/session/wallet...): {name}"))
    return out


# --------------------------------------------------------------------------- #
# Xabardan belgilarni ajratish
# --------------------------------------------------------------------------- #

def extract(message) -> Features:
    f = Features()
    raw_text = message.text or message.caption or ""
    f.text = clean(raw_text)

    urls: list[str] = []
    for ents, parse in (
        (message.entities, message.parse_entity),
        (message.caption_entities, message.parse_caption_entity),
    ):
        for e in ents or ():
            if e.type == "text_link" and e.url:
                urls.append(e.url)
            elif e.type == "url":
                urls.append(parse(e))
    urls += URL_RE.findall(f.text)

    rm = message.reply_markup
    if rm and getattr(rm, "inline_keyboard", None):
        for row in rm.inline_keyboard:
            for b in row:
                if b.web_app:
                    f.buttons.append(("web_app", b.web_app.url, b.text or ""))
                elif b.login_url:
                    f.buttons.append(("login", b.login_url.url, b.text or ""))
                elif b.url:
                    f.buttons.append(("url", b.url, b.text or ""))

    seen, uniq = set(), []
    for u in urls:
        t = _tidy_url(u)
        if t and t.lower() not in seen:
            seen.add(t.lower())
            uniq.append(t)
    f.urls = uniq

    if message.via_bot:
        f.via_bot = message.via_bot.username or str(message.via_bot.id)

    for attr in ("document", "video", "audio", "animation"):
        obj = getattr(message, attr, None)
        if obj:
            f.files.append((getattr(obj, "file_name", None) or "", obj.mime_type or ""))
    return f


# --------------------------------------------------------------------------- #
# Yakuniy baholash
# --------------------------------------------------------------------------- #

def evaluate(f: Features, whitelist: set[str], blacklist: set[str], threshold: int) -> Verdict:
    score = 0
    reasons: list[str] = []

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        reasons.append(f"{reason} (+{points})")

    all_urls: list[str] = list(f.urls)
    seen = {u.lower() for u in all_urls}

    for kind, url, label in f.buttons:
        host, _ = host_of(url)
        if url and url.lower() not in seen:
            seen.add(url.lower())
            all_urls.append(url)
        if domain_matches(host, whitelist):
            continue
        if kind == "web_app":
            add(50, f"Inline tugma Mini App ochadi: {host}")
        elif kind == "login":
            add(60, f"Tugma orqali Telegram login so'raladi: {host}")
        if label and KEYWORDS.search(label):
            add(15, f"Tugma matni shubhali: «{label}»")

    for u in all_urls:
        for pts, why in score_url(u, whitelist, blacklist):
            add(pts, why)

    if f.via_bot and f"@{f.via_bot.lower()}" not in whitelist and (f.buttons or all_urls):
        add(25, f"Inline bot orqali yuborilgan tugmali/havolali xabar: @{f.via_bot}")

    if f.text and KEYWORDS.search(f.text) and (all_urls or f.buttons or f.via_bot):
        add(20, "Matnda aldov/sovg'a/kripto kalit so'zlari")

    for name, mime in f.files:
        for pts, why in score_file(name, mime):
            add(pts, why)

    return Verdict(
        score=score,
        reasons=reasons,
        urls=all_urls,
        files=[n or "(nomsiz)" for n, _ in f.files],
        via_bot=f.via_bot,
        threshold=threshold,
    )


def features_from_text(text: str) -> Features:
    """/scan buyrug'i uchun: oddiy matndan Features yasaydi."""
    t = clean(text)
    return Features(text=t, urls=[_tidy_url(u) for u in URL_RE.findall(t)])
