import base64
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timezone

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI(
    title="FOREX AI SIGNALS",
    version="1.1.0",
    description="Exness Demo - Read Only"
)

TIMEFRAMES = ["MN1", "W1", "D1", "H4", "H1", "M15", "M5"]

MARKETS = {
    "gold": ["XAUUSD"],
    "forex": "ALL_PAIRS"
}

SYMBOL_RE = re.compile(r"^[A-Z0-9._]{3,20}$")


# ───────────────────────── حماية واجهتك أنت (اختياري) ─────────────────────────
# إذا أضفت متغير API_TOKEN في Render، يصير لازم الهيدر X-API-Token
# للوصول إلى /broker و /signal
def require_token(x_api_token: str | None = Header(default=None)):
    expected = os.environ.get("API_TOKEN")
    if expected:
        if not x_api_token or not hmac.compare_digest(x_api_token, expected):
            raise HTTPException(status_code=401, detail="Unauthorized")


# ───────────────────────── عميل Exness (قراءة فقط) ─────────────────────────
# المتغيرات المطلوبة في Render > Environment:
#   EXN_API_KEY, EXN_PRIVATE_KEY, EXN_ACCOUNT_ID, EXN_API_BASE_URL
def exness_configured() -> bool:
    keys = ("EXN_API_KEY", "EXN_PRIVATE_KEY", "EXN_ACCOUNT_ID", "EXN_API_BASE_URL")
    return all(os.environ.get(k) for k in keys)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _public_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


_key_cache: dict = {}


def load_private_key() -> Ed25519PrivateKey:
    if "key" in _key_cache:
        return _key_cache["key"]

    raw = os.environ["EXN_PRIVATE_KEY"].strip()
    key = None

    if "BEGIN" in raw:
        # مفتاح بصيغة PEM (يمكن كتابته في سطر واحد باستخدام \n)
        loaded = serialization.load_pem_private_key(
            raw.replace("\\n", "\n").encode(), password=None
        )
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("EXN_PRIVATE_KEY is not an Ed25519 key")
        key = loaded
    else:
        # مفتاح بصيغة hex (64 أو 128 خانة)
        data = bytes.fromhex(raw)
        if len(data) == 32:
            key = Ed25519PrivateKey.from_private_bytes(data)
        elif len(data) == 64:
            for seed, pub in ((data[:32], data[32:]), (data[32:], data[:32])):
                cand = Ed25519PrivateKey.from_private_bytes(seed)
                if _public_raw(cand) == pub:
                    key = cand
                    break
        if key is None:
            raise ValueError("Unrecognized EXN_PRIVATE_KEY format")

    _key_cache["key"] = key
    return key


def signed_headers(method: str, path: str, body: bytes = b"", idempotency_key: str = "") -> dict:
    """نفس طريقة التوقيع الموثقة عند Exness (EXN-* headers)."""
    api_key = os.environ["EXN_API_KEY"]
    timestamp = int(time.time() * 1000)
    payload = {
        "api_key": api_key,
        "idempotency_key": idempotency_key,
        "timestamp": timestamp,
        "sign_version": 1,
        "method": method.upper(),
        "path": path,
        "body_hash": b64url(hashlib.sha256(body).digest()),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode()
    signature = load_private_key().sign(payload_bytes)
    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": idempotency_key,
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload_bytes),
        "EXN-SIGN": b64url(signature),
    }


async def exness_get(path: str) -> dict:
    base = os.environ["EXN_API_BASE_URL"].rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            r = await client.get(base + path, headers=signed_headers("GET", path))
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Cannot reach Exness API")

    if r.status_code != 200:
        try:
            err = r.json()
        except ValueError:
            err = {}
        msg = err.get("error_message") if isinstance(err, dict) else None
        raise HTTPException(
            status_code=502,
            detail=f"Exness API error {r.status_code}" + (f": {msg}" if isinstance(msg, str) else "")
        )
    return r.json()


_account_cache: dict = {"t": 0.0, "data": None}


async def get_account_cached() -> dict:
    # كاش 30 ثانية حتى لا نستهلك حدود الطلبات
    if _account_cache["data"] is not None and time.time() - _account_cache["t"] < 30:
        return _account_cache["data"]
    account_id = os.environ["EXN_ACCOUNT_ID"].strip()
    if not account_id.isdigit():
        raise HTTPException(status_code=500, detail="EXN_ACCOUNT_ID must be digits only")
    data = await exness_get(f"/v1/configuration/accounts/{account_id}/account")
    _account_cache.update({"t": time.time(), "data": data})
    return data


# ───────────────────────── المسارات ─────────────────────────
@app.api_route("/", methods=["GET", "HEAD"])
def home():
    return {
        "application": "FOREX AI SIGNALS",
        "server": "ONLINE",
        "broker": "EXNESS",
        "account": "DEMO",
        "permission": "READ_ONLY",
        "trading": False,
        "version": "1.1.0"
    }


@app.get("/health")
def health():
    return {
        "status": "OK",
        "server_time": datetime.now(timezone.utc).isoformat(),
        "exness_credentials": "SET" if exness_configured() else "MISSING",
        "market_data": "NOT_CONNECTED"
    }


@app.get("/settings")
def settings():
    return {
        "markets": MARKETS,
        "timeframes": TIMEFRAMES,
        "analysis": [
            "SMC", "LIQUIDITY", "BOS", "CHOCH",
            "ORDER_BLOCK", "FVG", "RETEST"
        ],
        "execution": False
    }


@app.get("/signal/{symbol}", dependencies=[Depends(require_token)])
def get_signal(symbol: str):
    symbol = symbol.upper()

    if not SYMBOL_RE.match(symbol):
        raise HTTPException(status_code=400, detail="Invalid symbol")

    return {
        "symbol": symbol,
        "signal": "WAIT",
        "entry": None,
        "stop_loss": None,
        "TP1": None,
        "TP2": None,
        "TP3": None,
        "timeframes": TIMEFRAMES,
        "reason": "Candle data not connected yet",
        "generated_at": datetime.now(timezone.utc).isoformat()
    }


@app.get("/broker", dependencies=[Depends(require_token)])
async def broker():
    if not exness_configured():
        return {
            "broker": "EXNESS",
            "connection": "NOT_CONFIGURED",
            "permission": "READ_ONLY",
            "hint": "Add EXN_API_KEY, EXN_PRIVATE_KEY, EXN_ACCOUNT_ID, EXN_API_BASE_URL in Render > Environment"
        }

    account = await get_account_cached()
    return {
        "broker": "EXNESS",
        "connection": "CONNECTED",
        "permission": "READ_ONLY",
        "currency": account.get("currency"),
        "leverage": account.get("leverage")
    }
