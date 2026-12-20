
import base64
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI(
    title="FOREX AI SIGNALS",
    version="1.2.0",
    description="Exness Read Only - Signal System"
)

TIMEFRAMES = ["MN1", "W1", "D1", "H4", "H1", "M15", "M5"]

MARKETS = {
    "gold": ["XAUUSD"],
    "forex": "ALL_PAIRS"
}

SYMBOL_RE = re.compile(r"^[A-Z0-9._]{3,20}$")

# ─────────────── حماية التطبيق ───────────────

def require_token(x_api_token: str | None = Header(default=None)):
    expected = os.environ.get("API_TOKEN")

    if expected:
        if not x_api_token or not __import__("hmac").compare_digest(
            x_api_token, expected
        ):
            raise HTTPException(status_code=401, detail="Unauthorized")


# ─────────────── إعداد Exness ───────────────

def exness_configured():
    required = [
        "EXN_API_KEY",
        "EXN_PRIVATE_KEY",
        "EXN_ACCOUNT_ID"
    ]
    return all(os.environ.get(k) for k in required)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def base_url(value: str) -> str:
    parsed = urlsplit(value.strip())

    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Invalid Exness HTTPS host")

    return f"https://{parsed.netloc}"


# ─────────────── تحميل المفتاح ───────────────

_key_cache = {}


def load_private_key():

    if "key" in _key_cache:
        return _key_cache["key"]

    raw = os.environ["EXN_PRIVATE_KEY"].strip()

    if raw.startswith("-----BEGIN PRIVATE KEY-----"):

        key = serialization.load_pem_private_key(
            raw.replace("\\n", "\n").encode(),
            password=None
        )

        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Expected Ed25519 private key")

    else:

        if not re.fullmatch(r"[0-9a-fA-F]{128}", raw):
            raise ValueError("Expected 128 hexadecimal characters")

        data = bytes.fromhex(raw)

        # Exness: first 32 bytes are seed,
        # next 32 bytes are public key.

        key = Ed25519PrivateKey.from_private_bytes(data[:32])

        public = key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        )

        if public != data[32:]:
            raise ValueError("Private key public half mismatch")

    _key_cache["key"] = key
    return key


# ─────────────── توقيع طلبات GET ───────────────

def signed_headers(path_with_query: str):

    api_key = os.environ["EXN_API_KEY"]
    timestamp = int(time.time() * 1000)

    payload = {
        "api_key": api_key,
        "idempotency_key": "",
        "timestamp": timestamp,
        "sign_version": 1,
        "method": "GET",
        "path": path_with_query,
        "body_hash": b64url(hashlib.sha256(b"").digest())
    }

    payload_bytes = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    signature = load_private_key().sign(payload_bytes)

    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": "",
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload_bytes),
        "EXN-SIGN": b64url(signature),
        "Accept": "application/json",
        "User-Agent": "FOREX-AI-SIGNALS/1.2"
    }


# ─────────────── طلب GET آمن ───────────────

async def exness_get(host: str, path: str):

    try:

        headers = signed_headers(path)

        async with httpx.AsyncClient(
            timeout=15,
            follow_redirects=False
        ) as client:

            response = await client.get(
                host + path,
                headers=headers
            )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Cannot connect to Exness"
        )

    if response.status_code != 200:

        try:
            error = response.json()
        except ValueError:
            error = {}

        code = error.get("code", "UNKNOWN") if isinstance(error, dict) else "UNKNOWN"

        raise HTTPException(
            status_code=502,
            detail={
                "message": "Exness request failed",
                "http_status": response.status_code,
                "code": code
            }
        )

    try:
        return response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid Exness response"
        )


# ─────────────── اكتشاف Access Point ───────────────

_access_cache = {
    "host": None,
    "time": 0
}


async def discover_access_point():

    if (
        _access_cache["host"]
        and time.time() - _access_cache["time"] < 3600
    ):
        return _access_cache["host"]

    account_id = os.environ["EXN_ACCOUNT_ID"].strip()

    if not re.fullmatch(r"[1-9][0-9]*", account_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid account ID"
        )

    gateway = os.environ.get(
        "EXN_DISCOVERY_BASE_URL",
        "https://api.exness.com"
    )

    try:
        gateway = base_url(gateway)
    except ValueError:
        raise HTTPException(
            status_code=500,
            detail="Invalid discovery host"
        )

    path = (
        "/v1/trading/access-point"
        f"?account_id={account_id}"
    )

    discovery = await exness_get(gateway, path)

    access_point_value = discovery.get("access_point")

    if not isinstance(access_point_value, str):
        raise HTTPException(
            status_code=502,
            detail="Access Point missing from discovery"
        )

    try:
        access_point = base_url(access_point_value)
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid Access Point returned by Exness"
        )

    _access_cache.update({
        "host": access_point,
        "time": time.time()
    })

    return access_point


# ─────────────── بيانات الحساب ───────────────

_account_cache = {
    "time": 0,
    "data": None
}


async def get_account():

    if (
        _account_cache["data"] is not None
        and time.time() - _account_cache["time"] < 30
    ):
        return _account_cache["data"]

    account_id = os.environ["EXN_ACCOUNT_ID"].strip()

    host = await discover_access_point()

    path = (
        f"/v1/configuration/accounts/"
        f"{account_id}/account"
    )

    account = await exness_get(host, path)

    _account_cache.update({
        "time": time.time(),
        "data": account
    })

    return account


# ─────────────── واجهات التطبيق ───────────────

@app.api_route("/", methods=["GET", "HEAD"])
def home():

    return {
        "application": "FOREX AI SIGNALS",
        "server": "ONLINE",
        "broker": "EXNESS",
        "permission": "READ_ONLY",
        "trading": False,
        "version": "1.2.0"
    }


@app.get("/health")
def health():

    return {
        "status": "OK",
        "server_time": datetime.now(timezone.utc).isoformat(),
        "exness_credentials": (
            "SET" if exness_configured() else "MISSING"
        ),
        "market_data": "NOT_CONNECTED",
        "trading": False
    }


@app.get("/settings")
def settings():

    return {
        "markets": MARKETS,
        "timeframes": TIMEFRAMES,
        "analysis": [
            "SMC",
            "LIQUIDITY",
            "BOS",
            "CHOCH",
            "ORDER_BLOCK",
            "FVG",
            "RETEST"
        ],
        "news_filter": {
            "impact": "HIGH",
            "before_minutes": 15,
            "after_minutes": 15
        },
        "execution": False
    }


@app.get("/broker", dependencies=[Depends(require_token)])
async def broker():

    if not exness_configured():

        return {
            "broker": "EXNESS",
            "connection": "NOT_CONFIGURED"
        }

    account = await get_account()

    return {
        "broker": "EXNESS",
        "connection": "CONNECTED",
        "permission": "READ_ONLY",
        "currency": account.get("currency"),
        "leverage": account.get("leverage"),
        "trading": False
    }


@app.get("/signal/{symbol}", dependencies=[Depends(require_token)])
def get_signal(symbol: str):

    symbol = symbol.upper()

    if not SYMBOL_RE.fullmatch(symbol):
        raise HTTPException(
            status_code=400,
            detail="Invalid symbol"
        )

    return {
        "symbol": symbol,
        "signal": "WAIT",
        "entry": None,
        "stop_loss": None,
        "TP1": None,
        "TP2": None,
        "TP3": None,
        "timeframes": TIMEFRAMES,
        "reason": "Market candles and SMC engine not connected",
        "generated_at": datetime.now(timezone.utc).isoformat()
    }
