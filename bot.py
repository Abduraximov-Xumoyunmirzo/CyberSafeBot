"""
Telegram guruhlarini phishing / zararli fayl / userbot spamidan himoya qiluvchi bot.

Ishga tushirish:  python bot.py
"""
from __future__ import annotations

import asyncio
import html
import logging
import os
import time
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Bot ishlayapti")

    def log_message(self, *args):
        pass

def run_server():
    port = int(os.environ.get("PORT", 10000))
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()

threading.Thread(target=run_server, daemon=True).start()


from dotenv import load_dotenv
from telegram import (
    ChatPermissions, InlineKeyboardButton, InlineKeyboardMarkup, Message, Update,
)
from telegram.constants import ChatMemberStatus, ChatType, ParseMode
from telegram.error import BadRequest, Forbidden, TelegramError
from telegram.ext import (
    Application, CallbackQueryHandler, ChatMemberHandler, CommandHandler,
    ContextTypes, MessageHandler, filters,
)

from db import DB, norm_entry
from detector import (
    Verdict, evaluate, extract, features_from_text, host_of,
)

log = logging.getLogger("shield")
ACTIONS = ("delete", "mute", "ban")
TASKS: set[asyncio.Task] = set()  # fon vazifalariga havola (GC o'chirib yubormasligi uchun)


# --------------------------------------------------------------------------- #
# Sozlamalar
# --------------------------------------------------------------------------- #

@dataclass
class Config:
    token: str
    admin_ids: set[int]
    db_path: str
    threshold: int
    action: str

    @staticmethod
    def load() -> "Config":
        load_dotenv()
        token = os.getenv("BOT_TOKEN", "").strip()
        if not token:
            raise SystemExit("BOT_TOKEN topilmadi. .env faylini to'ldiring.")
        ids = {int(x) for x in os.getenv("ADMIN_IDS", "").replace(" ", "").split(",") if x.strip().lstrip("-").isdigit()}
        if not ids:
            raise SystemExit("ADMIN_IDS topilmadi. Telegram ID raqamingizni .env ga yozing.")
        action = os.getenv("ACTION", "delete").strip().lower()
        return Config(
            token=token,
            admin_ids=ids,
            db_path=os.getenv("DB_PATH", "data/shield.db"),
            threshold=int(os.getenv("THRESHOLD", "50")),
            action=action if action in ACTIONS else "delete",
        )


def cfg(ctx: ContextTypes.DEFAULT_TYPE) -> Config:
    return ctx.bot_data["cfg"]


def db(ctx: ContextTypes.DEFAULT_TYPE) -> DB:
    return ctx.bot_data["db"]


def threshold(ctx) -> int:
    return int(db(ctx).get("threshold", str(cfg(ctx).threshold)))


def action_mode(ctx) -> str:
    return db(ctx).get("action", cfg(ctx).action)


def notify_group(ctx) -> bool:
    return db(ctx).get("notify_group", "1") == "1"


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""), quote=False)


def defang(u: str) -> str:
    """Admin tasodifan bosib yubormasligi uchun havolani 'o'chiradi'."""
    u = u.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return u.replace(".", "[.]")


def spawn(coro) -> None:
    t = asyncio.create_task(coro)
    TASKS.add(t)
    t.add_done_callback(TASKS.discard)


def is_admin_user(ctx, user_id: int | None) -> bool:
    return user_id is not None and user_id in cfg(ctx).admin_ids


# --------------------------------------------------------------------------- #
# Guruh adminligini tekshirish (kesh bilan)
# --------------------------------------------------------------------------- #

_ADMIN_CACHE: dict[tuple[int, int], tuple[float, bool]] = {}


async def is_chat_admin(ctx, chat_id: int, user_id: int) -> bool:
    key = (chat_id, user_id)
    hit = _ADMIN_CACHE.get(key)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        m = await ctx.bot.get_chat_member(chat_id, user_id)
        ok = m.status in (ChatMemberStatus.ADMINISTRATOR, ChatMemberStatus.OWNER)
    except TelegramError:
        ok = False
    _ADMIN_CACHE[key] = (time.time(), ok)
    return ok


# --------------------------------------------------------------------------- #
# Guruh xabarlarini tekshirish
# --------------------------------------------------------------------------- #

async def on_group_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    chat = update.effective_chat
    if not msg or not chat:
        return
    user = msg.from_user
    # anonim admin yoki kanal nomidan avtomatik forward
    if msg.sender_chat and msg.sender_chat.id == chat.id:
        return
    if msg.is_automatic_forward:
        return
    if user:
        if user.id == ctx.bot.id or is_admin_user(ctx, user.id) or db(ctx).is_trusted(user.id):
            return
        if await is_chat_admin(ctx, chat.id, user.id):
            return

    d = db(ctx)
    d.touch_chat(chat.id, chat.title or "", chat.type)

    feats = extract(msg)
    if not feats.has_content():
        return
    verdict = evaluate(feats, d.whitelist(), d.blacklist(), threshold(ctx))
    if not verdict.dangerous:
        return
    await handle_threat(update, ctx, msg, verdict)


async def handle_threat(update: Update, ctx, msg: Message, v: Verdict) -> None:
    chat = update.effective_chat
    user = msg.from_user
    mode = action_mode(ctx)

    # 1) xabarni o'chirish
    deleted = False
    try:
        await msg.delete()
        deleted = True
    except TelegramError as e:
        log.warning("O'chirib bo'lmadi chat=%s: %s", chat.id, e)

    # 2) jazo
    done = "o'chirildi" if deleted else "o'chirilmadi (bot admin emas?)"
    if user and mode == "mute":
        try:
            until = datetime.now(timezone.utc) + timedelta(hours=24)
            await ctx.bot.restrict_chat_member(
                chat.id, user.id, ChatPermissions(can_send_messages=False), until_date=until)
            done += " + 24 soatga mute"
        except TelegramError as e:
            log.warning("Mute xato: %s", e)
            done += " (mute bo'lmadi)"
    elif user and mode == "ban":
        try:
            await ctx.bot.ban_chat_member(chat.id, user.id, revoke_messages=True)
            done += " + ban (barcha xabarlari o'chirildi)"
        except TelegramError as e:
            log.warning("Ban xato: %s", e)
            done += " (ban bo'lmadi)"

    # 3) bazaga yozish
    inc_id = db(ctx).log_incident(
        chat_id=chat.id, chat_title=chat.title, user_id=user.id if user else None,
        username=user.username if user else None, full_name=user.full_name if user else None,
        score=v.score, reasons=v.reasons, urls=v.urls, files=v.files, via_bot=v.via_bot,
        action=mode, deleted=deleted,
    )

    # 4) guruhga qisqa ogohlantirish (avto-o'chadi)
    if notify_group(ctx) and deleted:
        spawn(group_notice(ctx, chat.id, user))

    # 5) adminga hisobot
    await notify_admins(ctx, chat, user, v, done, inc_id)


async def group_notice(ctx, chat_id: int, user) -> None:
    name = esc(user.full_name) if user else "Foydalanuvchi"
    try:
        m = await ctx.bot.send_message(
            chat_id, f"🛡 <b>{name}</b> yuborgan xavfli xabar o'chirildi.", parse_mode=ParseMode.HTML)
        await asyncio.sleep(15)
        await m.delete()
    except TelegramError:
        pass


def sender_line(user) -> str:
    if not user:
        return "Noma'lum (kanal/anonim)"
    uname = f" @{esc(user.username)}" if user.username else ""
    return f'<a href="tg://user?id={user.id}">{esc(user.full_name)}</a>{uname} (<code>{user.id}</code>)'


def build_report(chat, user, v: Verdict, done: str) -> str:
    lines = [
        "🚨 <b>Xavfli xabar aniqlandi</b>",
        "",
        f"👤 <b>Yuboruvchi:</b> {sender_line(user)}",
        f"💬 <b>Guruh:</b> {esc(chat.title)} (<code>{chat.id}</code>)",
        f"🕒 <b>Vaqt:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"⚖️ <b>Xavf bali:</b> {v.score} (chegara: {v.threshold})",
        f"🛠 <b>Amal:</b> {esc(done)}",
    ]
    if v.via_bot:
        lines.append(f"🤖 <b>Inline bot:</b> @{esc(v.via_bot)}")
    if v.urls:
        lines += ["", "🔗 <b>Havolalar</b> (bosmang):"]
        lines += [f"• <code>{esc(defang(u))[:200]}</code>" for u in v.urls[:8]]
    if v.files:
        lines += ["", "📎 <b>Fayllar:</b>"] + [f"• <code>{esc(f)[:120]}</code>" for f in v.files[:5]]
    lines += ["", "🔍 <b>Sabablar:</b>"] + [f"• {esc(r)}" for r in v.reasons[:12]]
    return "\n".join(lines)[:4000]


def report_keyboard(chat_id: int, user) -> InlineKeyboardMarkup | None:
    if not user:
        return None
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🚫 Ban", callback_data=f"ban|{chat_id}|{user.id}"),
            InlineKeyboardButton("🔇 Mute 24s", callback_data=f"mute|{chat_id}|{user.id}"),
        ],
        [
            InlineKeyboardButton("♻️ Qaytarish (unban/unmute)", callback_data=f"undo|{chat_id}|{user.id}"),
        ],
        [
            InlineKeyboardButton("✅ Ishonchli (xato aniqlash)", callback_data=f"trust|{chat_id}|{user.id}"),
        ],
    ])


async def notify_admins(ctx, chat, user, v: Verdict, done: str, inc_id: int) -> None:
    text = build_report(chat, user, v, done)
    kb = report_keyboard(chat.id, user)
    for admin_id in cfg(ctx).admin_ids:
        try:
            await ctx.bot.send_message(
                admin_id, text, parse_mode=ParseMode.HTML, reply_markup=kb,
                disable_web_page_preview=True)
        except Forbidden:
            log.warning("Admin %s botni /start qilmagan, xabar yuborib bo'lmadi", admin_id)
        except TelegramError as e:
            log.error("Admin %s ga yuborishda xato: %s", admin_id, e)


# --------------------------------------------------------------------------- #
# Hisobot tugmalari
# --------------------------------------------------------------------------- #

async def on_callback(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    if not q or not q.data:
        return
    if not is_admin_user(ctx, q.from_user.id):
        await q.answer("Ruxsat yo'q.", show_alert=True)
        return
    try:
        act, chat_id_s, user_id_s = q.data.split("|")
        chat_id, user_id = int(chat_id_s), int(user_id_s)
    except ValueError:
        await q.answer()
        return

    result = ""
    try:
        if act == "ban":
            await ctx.bot.ban_chat_member(chat_id, user_id, revoke_messages=True)
            result = "🚫 Ban qilindi (barcha xabarlari o'chirildi)."
        elif act == "mute":
            until = datetime.now(timezone.utc) + timedelta(hours=24)
            await ctx.bot.restrict_chat_member(
                chat_id, user_id, ChatPermissions(can_send_messages=False), until_date=until)
            result = "🔇 24 soatga mute qilindi."
        elif act == "undo":
            await ctx.bot.unban_chat_member(chat_id, user_id, only_if_banned=True)
            perms = (await ctx.bot.get_chat(chat_id)).permissions or ChatPermissions(can_send_messages=True)
            await ctx.bot.restrict_chat_member(chat_id, user_id, perms)
            result = "♻️ Cheklovlar olib tashlandi."
        elif act == "trust":
            db(ctx).trust(user_id)
            try:
                await ctx.bot.unban_chat_member(chat_id, user_id, only_if_banned=True)
            except TelegramError:
                pass
            result = "✅ Foydalanuvchi ishonchli ro'yxatga qo'shildi (tekshirilmaydi)."
    except BadRequest as e:
        result = f"⚠️ Bajarilmadi: {e.message}"
    except TelegramError as e:
        result = f"⚠️ Xato: {e}"

    await q.answer(result[:190], show_alert=False)
    try:
        await q.edit_message_text(
            (q.message.text_html or "") + f"\n\n<b>➡️ {esc(result)}</b>",
            parse_mode=ParseMode.HTML, reply_markup=q.message.reply_markup,
            disable_web_page_preview=True)
    except TelegramError:
        pass


# --------------------------------------------------------------------------- #
# Bot guruhga qo'shilganda / huquqi o'zgarganda
# --------------------------------------------------------------------------- #

async def on_my_chat_member(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    ev = update.my_chat_member
    if not ev or ev.chat.type not in (ChatType.GROUP, ChatType.SUPERGROUP):
        return
    new = ev.new_chat_member
    d = db(ctx)
    d.touch_chat(ev.chat.id, ev.chat.title or "", ev.chat.type)
    if new.status == ChatMemberStatus.ADMINISTRATOR:
        miss = []
        if not getattr(new, "can_delete_messages", False):
            miss.append("xabarlarni o'chirish")
        if not getattr(new, "can_restrict_members", False):
            miss.append("a'zolarni cheklash/ban qilish")
        text = (f"✅ Bot <b>{esc(ev.chat.title)}</b> guruhida admin bo'ldi."
                + (f"\n⚠️ Yetishmayotgan huquqlar: {', '.join(miss)}." if miss else "\nHamma kerakli huquqlar bor."))
    elif new.status == ChatMemberStatus.MEMBER:
        text = (f"⚠️ Bot <b>{esc(ev.chat.title)}</b> guruhiga oddiy a'zo sifatida qo'shildi.\n"
                "Himoya ishlashi uchun uni <b>admin</b> qiling "
                "(xabarlarni o'chirish va a'zolarni cheklash huquqi bilan).")
    else:
        return
    for aid in cfg(ctx).admin_ids:
        try:
            await ctx.bot.send_message(aid, text, parse_mode=ParseMode.HTML)
        except TelegramError:
            pass


# --------------------------------------------------------------------------- #
# Shaxsiy chat: buyruqlar va tekshiruv
# --------------------------------------------------------------------------- #

HELP = (
    "🛡 <b>CyberSafe Bot</b>: guruhlarni phishing, zararli fayl va userbot spamidan himoya qiladi.\n\n"
    "<b>Sozlash:</b>\n"
    "1. Meni guruhga qo'shing va <b>admin</b> qiling (xabarlarni o'chirish + a'zolarni cheklash).\n"
    "2. Xavfli xabar topilsa, o'chiraman va sizga hisobot yuboraman.\n\n"
    "<b>Buyruqlar (faqat admin):</b>\n"
    "/status: joriy sozlamalar\n"
    "/stats: statistika\n"
    "/chats: himoyadagi guruhlar\n"
    "/action <code>delete|mute|ban</code>: xavfli xabar yuboruvchiga nima qilinsin\n"
    "/threshold <code>N</code>: sezgirlik (past = qattiqroq, standart 50)\n"
    "/notify <code>on|off</code>: guruhda qisqa ogohlantirish\n"
    "/whitelist <code>add|del|list</code> [domen yoki @bot]\n"
    "/blacklist <code>add|del|list</code> [domen]\n"
    "/trust <code>user_id</code>, /untrust <code>user_id</code>\n\n"
    "<b>Hamma uchun:</b>\n"
    "/scan <code>matn yoki havola</code>: tekshirish. Shubhali xabarni menga "
    "<b>forward</b> ham qilishingiz mumkin."
)


def admin_only(fn):
    async def wrapper(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
        u = update.effective_user
        if not u or not is_admin_user(ctx, u.id):
            if update.effective_message:
                await update.effective_message.reply_text("⛔ Bu buyruq faqat bot egasi uchun.")
            return
        return await fn(update, ctx)
    return wrapper


async def cmd_start(update: Update, ctx) -> None:
    await update.effective_message.reply_text(HELP, parse_mode=ParseMode.HTML)


@admin_only
async def cmd_status(update: Update, ctx) -> None:
    d = db(ctx)
    await update.effective_message.reply_text(
        "⚙️ <b>Sozlamalar</b>\n"
        f"• Chegara: <b>{threshold(ctx)}</b>\n"
        f"• Amal: <b>{action_mode(ctx)}</b>\n"
        f"• Guruhga ogohlantirish: <b>{'yoqilgan' if notify_group(ctx) else 'o`chirilgan'}</b>\n"
        f"• Oq ro'yxat: {len(d.whitelist())} ta, qora ro'yxat: {len(d.blacklist())} ta\n"
        f"• Adminlar: {', '.join(map(str, sorted(cfg(ctx).admin_ids)))}",
        parse_mode=ParseMode.HTML)


@admin_only
async def cmd_stats(update: Update, ctx) -> None:
    s = db(ctx).stats()
    top = "\n".join(
        f"• {esc(t['full_name'] or '-')} {('@' + esc(t['username'])) if t['username'] else ''} "
        f"(<code>{t['user_id']}</code>): {t['n']} ta" for t in s["top"]) or "—"
    await update.effective_message.reply_text(
        f"📊 <b>Statistika</b>\n• Jami: <b>{s['total']}</b>\n• 24 soat: <b>{s['day']}</b>\n"
        f"• 7 kun: <b>{s['week']}</b>\n• Guruhlar: <b>{s['chats']}</b>\n\n"
        f"<b>Eng ko'p xavfli xabar yuborganlar:</b>\n{top}",
        parse_mode=ParseMode.HTML)


@admin_only
async def cmd_chats(update: Update, ctx) -> None:
    rows = db(ctx).chats()
    if not rows:
        await update.effective_message.reply_text("Hozircha guruh yo'q.")
        return
    await update.effective_message.reply_text(
        "💬 <b>Guruhlar</b>\n" + "\n".join(
            f"• {esc(r['title'])} (<code>{r['chat_id']}</code>)" for r in rows[:50]),
        parse_mode=ParseMode.HTML)


@admin_only
async def cmd_action(update: Update, ctx) -> None:
    arg = (ctx.args[0].lower() if ctx.args else "")
    if arg not in ACTIONS:
        await update.effective_message.reply_text(
            "Ishlatish: /action delete | mute | ban\n"
            "• delete: faqat o'chiradi\n• mute: o'chiradi + 24 soat mute\n"
            "• ban: o'chiradi + ban (barcha xabarlari ham o'chadi)")
        return
    db(ctx).set("action", arg)
    await update.effective_message.reply_text(f"✅ Amal: {arg}")


@admin_only
async def cmd_threshold(update: Update, ctx) -> None:
    if not ctx.args or not ctx.args[0].isdigit() or not (10 <= int(ctx.args[0]) <= 300):
        await update.effective_message.reply_text(
            f"Ishlatish: /threshold 10..300 (hozir {threshold(ctx)}).\nPast son = qattiqroq, ko'proq xato aniqlash.")
        return
    db(ctx).set("threshold", ctx.args[0])
    await update.effective_message.reply_text(f"✅ Chegara: {ctx.args[0]}")


@admin_only
async def cmd_notify(update: Update, ctx) -> None:
    arg = (ctx.args[0].lower() if ctx.args else "")
    if arg not in ("on", "off"):
        await update.effective_message.reply_text("Ishlatish: /notify on | off")
        return
    db(ctx).set("notify_group", "1" if arg == "on" else "0")
    await update.effective_message.reply_text(f"✅ Guruh ogohlantirishi: {arg}")


async def _list_cmd(update: Update, ctx, table: str) -> None:
    d = db(ctx)
    sub = ctx.args[0].lower() if ctx.args else "list"
    val = ctx.args[1] if len(ctx.args) > 1 else ""
    m = update.effective_message
    if sub == "list":
        items = sorted(d._list(table))
        await m.reply_text(f"{table}:\n" + ("\n".join(f"• {i}" for i in items) or "— bo'sh —"))
    elif sub == "add" and val:
        try:
            await m.reply_text(f"✅ Qo'shildi: {d.list_add(table, val)}")
        except ValueError:
            await m.reply_text("Noto'g'ri qiymat.")
    elif sub == "del" and val:
        await m.reply_text("✅ O'chirildi" if d.list_del(table, val) else "Topilmadi.")
    else:
        await m.reply_text(f"Ishlatish: /{table} add|del|list [domen yoki @bot]")


@admin_only
async def cmd_whitelist(update: Update, ctx) -> None:
    await _list_cmd(update, ctx, "whitelist")


@admin_only
async def cmd_blacklist(update: Update, ctx) -> None:
    await _list_cmd(update, ctx, "blacklist")


@admin_only
async def cmd_trust(update: Update, ctx) -> None:
    if ctx.args and ctx.args[0].lstrip("-").isdigit():
        db(ctx).trust(int(ctx.args[0]))
        await update.effective_message.reply_text("✅ Ishonchli ro'yxatga qo'shildi.")
    else:
        await update.effective_message.reply_text("Ishlatish: /trust user_id")


@admin_only
async def cmd_untrust(update: Update, ctx) -> None:
    ok = ctx.args and ctx.args[0].lstrip("-").isdigit() and db(ctx).untrust(int(ctx.args[0]))
    await update.effective_message.reply_text("✅ Olib tashlandi." if ok else "Topilmadi.")


def verdict_text(v: Verdict) -> str:
    head = "🚨 <b>XAVFLI</b>" if v.dangerous else ("⚠️ <b>Shubhali</b>" if v.score >= v.threshold // 2 else "✅ <b>Xavfsiz ko'rinadi</b>")
    lines = [f"{head}: ball {v.score}/{v.threshold}"]
    if v.reasons:
        lines += [f"• {esc(r)}" for r in v.reasons[:12]]
    lines.append("\n<i>Bu avtomatik tahlil, 100% kafolat emas.</i>")
    return "\n".join(lines)


async def cmd_scan(update: Update, ctx) -> None:
    m = update.effective_message
    src = m.reply_to_message
    text = " ".join(ctx.args) if ctx.args else ""
    if src and not text:
        feats = extract(src)
    elif text:
        feats = features_from_text(text)
    else:
        await m.reply_text("Ishlatish: /scan <matn yoki havola> yoki xabarga reply qilib /scan")
        return
    d = db(ctx)
    v = evaluate(feats, d.whitelist(), d.blacklist(), threshold(ctx))
    await m.reply_text(verdict_text(v), parse_mode=ParseMode.HTML)


async def on_private_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """Shaxsiy chatda yuborilgan (forward qilingan) xabarni tahlil qilish."""
    m = update.effective_message
    feats = extract(m)
    if not feats.has_content():
        return
    d = db(ctx)
    v = evaluate(feats, d.whitelist(), d.blacklist(), threshold(ctx))
    await m.reply_text(verdict_text(v), parse_mode=ParseMode.HTML)


async def on_error(update: object, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    log.error("Kutilmagan xato", exc_info=ctx.error)


# --------------------------------------------------------------------------- #

def build_app(config: Config) -> Application:
    app = Application.builder().token(config.token).build()
    app.bot_data["cfg"] = config
    app.bot_data["db"] = DB(config.db_path)

    private = filters.ChatType.PRIVATE
    group = filters.ChatType.GROUPS

    for name, fn in [
        ("start", cmd_start), ("help", cmd_start), ("status", cmd_status),
        ("stats", cmd_stats), ("chats", cmd_chats), ("action", cmd_action),
        ("threshold", cmd_threshold), ("notify", cmd_notify),
        ("whitelist", cmd_whitelist), ("blacklist", cmd_blacklist),
        ("trust", cmd_trust), ("untrust", cmd_untrust), ("scan", cmd_scan),
    ]:
        app.add_handler(CommandHandler(name, fn, filters=private | group if name == "scan" else private))

    app.add_handler(CallbackQueryHandler(on_callback))
    app.add_handler(ChatMemberHandler(on_my_chat_member, ChatMemberHandler.MY_CHAT_MEMBER))

    # guruhlar: yangi VA tahrirlangan xabarlar (hujumchilar keyin tahrirlab ham yuboradi)
    app.add_handler(MessageHandler(group & ~filters.COMMAND & ~filters.StatusUpdate.ALL, on_group_message))
    app.add_handler(MessageHandler(private & ~filters.COMMAND, on_private_message))
    app.add_error_handler(on_error)
    return app


def main() -> None:
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s: %(message)s", level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    config = Config.load()
    app = build_app(config)
    log.info("Shield Bot ishga tushdi. Adminlar: %s", sorted(config.admin_ids))
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
