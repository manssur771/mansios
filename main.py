import os
import json
import hmac
import hashlib
import time
import sqlite3
from urllib.parse import parse_qsl
from datetime import datetime, timezone
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID = os.getenv("ADMIN_CHAT_ID", "").strip()
DB_PATH = os.getenv("DB_PATH", "mansios.db")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()
MINI_APP_URL = os.getenv("MINI_APP_URL", "https://manssios.onrender.com").strip()

ALLOWED_ORIGINS = [
    x.strip() for x in os.getenv(
        "ALLOWED_ORIGINS", "https://manssios.onrender.com"
    ).split(",") if x.strip()
]

ALLOWED_APPS = {
    "sber": "Сбербанк",
    "tbank": "Т-Банк",
    "alfa": "Альфа-Банк",
    "gosuslugi": "Госуслуги",
    "vk": "ВКонтакте",
    "telegram": "Telegram",
    "other": "Другие приложения",
}


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_user_id TEXT NOT NULL,
                username TEXT,
                first_name TEXT,
                app_id TEXT NOT NULL,
                app_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                created_at TEXT NOT NULL
            )
        """)
        conn.commit()


async def telegram_api(method: str, payload: dict):
    if not BOT_TOKEN:
        raise RuntimeError("BOT_TOKEN is not configured")
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/{method}",
            json=payload,
        )
    data = response.json()
    if response.status_code != 200 or not data.get("ok"):
        raise RuntimeError(f"Telegram API error: {data}")
    return data.get("result")


async def set_webhook():
    if not BOT_TOKEN or not PUBLIC_BASE_URL or not WEBHOOK_SECRET:
        print("Webhook not configured: set BOT_TOKEN, PUBLIC_BASE_URL and WEBHOOK_SECRET")
        return
    await telegram_api("setWebhook", {
        "url": f"{PUBLIC_BASE_URL}/telegram/webhook",
        "secret_token": WEBHOOK_SECRET,
        "allowed_updates": ["message"],
        "drop_pending_updates": False,
    })
    print("Telegram webhook configured")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    try:
        await set_webhook()
    except Exception as exc:
        print(f"Could not configure Telegram webhook: {exc}")
    yield


app = FastAPI(title="MANSiOS API", version="1.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Telegram-Init-Data"],
)


def verify_telegram_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN is not configured")
    if not init_data:
        raise HTTPException(status_code=401, detail="Telegram initData is missing")

    parsed = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Invalid Telegram initData")

    data_check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(parsed.items())
    )
    secret_key = hmac.new(
        b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256
    ).digest()
    calculated_hash = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        raise HTTPException(status_code=401, detail="Telegram initData signature mismatch")

    auth_date = int(parsed.get("auth_date", "0"))
    if auth_date == 0 or time.time() - auth_date > 86400:
        raise HTTPException(status_code=401, detail="Telegram session expired")

    try:
        user = json.loads(parsed.get("user", "{}"))
    except json.JSONDecodeError:
        raise HTTPException(status_code=401, detail="Invalid Telegram user data")

    if not user.get("id"):
        raise HTTPException(status_code=401, detail="Telegram user not found")
    return user


class OrderRequest(BaseModel):
    app_id: str = Field(min_length=1, max_length=40)


@app.get("/")
async def root():
    return {"service": "MANSiOS API", "status": "ok"}


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/telegram/webhook")
async def telegram_webhook(request: Request):
    if not WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="Webhook secret is not configured")
    supplied_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(supplied_secret, WEBHOOK_SECRET):
        raise HTTPException(status_code=403, detail="Invalid webhook secret")

    update = await request.json()
    message = update.get("message") or {}
    text = (message.get("text") or "").strip()
    chat = message.get("chat") or {}
    chat_id = chat.get("id")

    if not chat_id or not text:
        return {"ok": True}

    command = text.split()[0].split("@")[0].lower()
    if command == "/start":
        await telegram_api("sendMessage", {
            "chat_id": chat_id,
            "text": (
                "Добро пожаловать в MANSiOS!\n\n"
                "Открой каталог приложений кнопкой ниже. "
                "Выбери приложение и отправь заявку на помощь."
            ),
            "reply_markup": {
                "inline_keyboard": [[
                    {"text": "Открыть MANSiOS", "web_app": {"url": MINI_APP_URL}}
                ]]
            }
        })
    elif command == "/help":
        await telegram_api("sendMessage", {
            "chat_id": chat_id,
            "text": "MANSiOS — каталог приложений и помощь с настройкой iPhone. Используй кнопку «Открыть MANSiOS»."
        })

    return {"ok": True}


@app.post("/api/request")
async def create_request(payload: OrderRequest, request: Request):
    user = verify_telegram_init_data(
        request.headers.get("X-Telegram-Init-Data", "")
    )

    app_name = ALLOWED_APPS.get(payload.app_id)
    if not app_name:
        raise HTTPException(status_code=400, detail="Unknown application")

    created_at = datetime.now(timezone.utc).isoformat()
    username = user.get("username", "")
    first_name = user.get("first_name", "")

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(
            """INSERT INTO orders
               (telegram_user_id, username, first_name, app_id, app_name, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (str(user["id"]), username, first_name, payload.app_id, app_name, created_at),
        )
        order_id = cursor.lastrowid
        conn.commit()

    if BOT_TOKEN and ADMIN_CHAT_ID:
        who = f"@{username}" if username else (first_name or "Без имени")
        message = (
            f"🆕 Новая заявка MANSiOS №{order_id}\n"
            f"Приложение: {app_name}\n"
            f"Клиент: {who}\n"
            f"Telegram ID: {user['id']}\n"
            f"Статус: новая"
        )
        try:
            await telegram_api("sendMessage", {
                "chat_id": ADMIN_CHAT_ID,
                "text": message,
            })
        except Exception as exc:
            print(f"Order {order_id} saved; admin notification failed: {exc}")
            return {
                "ok": True,
                "order_id": order_id,
                "status": "new",
                "notification": "failed"
            }

    return {"ok": True, "order_id": order_id, "status": "new"}
