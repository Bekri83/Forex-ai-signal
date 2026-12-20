import os
import re
import json
import time
import base64
import hashlib
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI

app = FastAPI(
    title="FOREX AI SIGNALS",
    version="1.3.0"
)

TIMEFRAMES = ["MN1", "W1", "D1", "H4", "H1", "M15", "M5"]

SETTINGS = {
    "markets": {
        "gold": ["XAUUSD"],
        "forex": "ALL_PAIRS"
    },
    "timeframes": TIMEFRAMES,
    "analysis": [
        "SMC", "LIQUIDITY", "BOS", "CHOCH",
        "ORDER_BLOCK", "FVG", "RETEST"
    ],
    "news_filter": {
        "impact": "HIGH",
        "before_minutes": 15,
        "after_minutes": 15
    },
    "execution": False
}

access_point_cache = None


def required_env(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"Missing environment variable: {name}")
    return value


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def load_signing_key(value):
    value = value.strip()

    if value.startswith("-----BEGIN PRIVATE KEY-----"):
        key = serialization.load_pem_private_key(
            value.encode(),
            password=None
        )
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Private key must be Ed25519")
        return key

    if not re.fullmatch(r"[0-9a-fA-F]{128}", value):
        raise ValueError("Private key must contain 128 hex characters")

    raw = bytes.fromhex(value)
    key = Ed25519PrivateKey.from_private_bytes(raw[:32])

    public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

    if public != raw[32:]:
        raise ValueError("Private key validation failed")

    return key


def base_url(value):
    url = urlsplit(value)

    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.path not in ("", "/")
        or url.query
        or url.fragment
    ):
        raise ValueError("Invalid HTTPS host")

    return f"https://{url.netloc}"


def signed_headers(api_key, key, path):
    timestamp = int(time.time() * 1000)

    payload = json.dumps(
        {
            "api_key": api_key,
            "idempotency_key": "",
            "timestamp": timestamp,
            "sign_version": 1,
            "method": "GET",
            "path": path,
            "body_hash": b64url(hashlib.sha256(b"").digest())
        },
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": "",
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload),
        "EXN-SIGN": b64url(key.sign(payload))
    }


async def exness_get(host, path, api_key, key):
    headers = signed_headers(api_key, key, path)

    async with httpx.AsyncClient(
        timeout=15,
        follow_redirects=False
    ) as client:
        response = await client.get(
            host + path,
            headers=headers
        )

    if response.status_code != 200:
        raise ValueError(
            f"Exness request failed: HTTP {response.status_code}"
        )

    return response.json()


async def connect_exness():
    global access_point_cache

    api_key = required_env("EXN_API_KEY")
    account_id = required_env("EXN_ACCOUNT_ID")
    private_key = load_signing_key(
        required_env("EXN_PRIVATE_KEY")
    )

    if not re.fullmatch(r"[1-9][0-9]{0,19}", account_id):
        raise ValueError("Invalid account ID")

    if int(account_id) > 18446744073709551615:
        raise ValueError("Account ID is out of range")

    if not access_point_cache:
        gateway = base_url(
            required_env("EXN_DISCOVERY_BASE_URL")
        )

        discovery_path = (
            f"/v1/trading/access-point?account_id={account_id}"
        )

        discovery = await exness_get(
            gateway,
            discovery_path,
            api_key,
            private_key
        )

        access_point = discovery.get("access_point")

        if not isinstance(access_point, str) or not access_point:
            raise ValueError("Access Point missing in response")

        access_point_cache = base_url(access_point)

    account_path = (
        f"/v1/configuration/accounts/{account_id}/account"
    )

    account = await exness_get(
        access_point_cache,
        account_path,
        api_key,
        private_key
    )

    return account


@app.get("/")
async def home():
    return {
        "application": "FOREX AI SIGNALS",
        "server": "ONLINE",
        "broker": "EXNESS",
        "permission": "READ_ONLY",
        "trading": False,
        "version": "1.3.0"
    }


@app.get("/health")
async def health():
    configured = all([
        os.getenv("EXN_API_KEY"),
        os.getenv("EXN_PRIVATE_KEY"),
        os.getenv("EXN_ACCOUNT_ID"),
        os.getenv("EXN_DISCOVERY_BASE_URL")
    ])

    return {
        "status": "OK",
        "server_time": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime()
        ),
        "exness_credentials": (
            "CONFIGURED" if configured else "MISSING"
        ),
        "market_data": "NOT_CONNECTED",
        "trading": False
    }


@app.get("/settings")
async def settings():
    return SETTINGS


@app.get("/broker")
async def broker():
    try:
        account = await connect_exness()

        return {
            "broker": "EXNESS",
            "connection": "CONNECTED",
            "permission": "READ_ONLY",
            "trading": False,
            "account": account
        }

    except Exception as error:
        return {
            "broker": "EXNESS",
            "connection": "FAILED",
            "trading": False,
            "error": str(error)
        }


@app.get("/signal/{symbol}")
async def signal(symbol: str):
    symbol = symbol.upper()

    if not re.fullmatch(r"[A-Z0-9._-]{3,20}", symbol):
        return {"error": "Invalid symbol"}

    return {
        "symbol": symbol,
        "signal": "WAIT",
        "reason": "Verified market data and analysis engine are not connected",
        "trading": False
    }
