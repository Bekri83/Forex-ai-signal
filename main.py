
import os
import re
import json
import base64
import hashlib
import time

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx

from fastapi import FastAPI
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

app = FastAPI(title="FOREX AI SIGNALS", version="1.4.0")

TIMEFRAMES = ["MN1", "W1", "D1", "H4", "H1", "M15", "M5"]

SETTINGS = {
    "markets": {
        "gold": ["XAUUSD"],
        "forex": "ALL_PAIRS"
    },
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

access_point_cache = None
account_cache = None


def required_env(name):
    value = os.getenv(name)

    if not value:
        raise RuntimeError(
            f"Missing environment variable: {name}"
        )

    return value.strip()


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def load_signing_key():
    raw = required_env("EXN_PRIVATE_KEY")

    if "BEGIN" in raw:
        key = serialization.load_pem_private_key(
            raw.replace("\\n", "\n").encode(),
            password=None
        )

        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError(
                "Private key must be Ed25519"
            )

        return key

    clean = re.sub(r"[^0-9a-fA-F]", "", raw)

    try:
        key_bytes = bytes.fromhex(clean)
    except ValueError:
        raise RuntimeError(
            "Invalid private key format"
        )

    if len(key_bytes) == 32:
        return Ed25519PrivateKey.from_private_bytes(
            key_bytes
        )

    if len(key_bytes) == 64:
        seed = key_bytes[:32]
        supplied_public = key_bytes[32:]

        key = Ed25519PrivateKey.from_private_bytes(seed)

        actual_public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

        if actual_public != supplied_public:
            raise RuntimeError(
                "Private key public-key check failed"
            )

        return key

    raise RuntimeError(
        "Unsupported Ed25519 private key length"
    )


def signed_headers(api_key, private_key, path):
    timestamp = int(time.time() * 1000)

    empty_body_hash = b64url(
        hashlib.sha256(b"").digest()
    )

    payload = {
        "api_key": api_key,
        "idempotency_key": "",
        "timestamp": timestamp,
        "sign_version": 1,
        "method": "GET",
        "path": path,
        "body_hash": empty_body_hash
    }

    payload_bytes = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    signature = private_key.sign(payload_bytes)

    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": "",
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload_bytes),
        "EXN-SIGN": b64url(signature),
        "Accept": "application/json",
        "User-Agent": "FOREX-AI-SIGNALS/1.4.0"
    }


async def exness_get(host, path, api_key, private_key):
    headers = signed_headers(
        api_key,
        private_key,
        path
    )

    async with httpx.AsyncClient(
        timeout=25,
        follow_redirects=True
    ) as client:

        response = await client.get(
            host.rstrip("/") + path,
            headers=headers
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"Exness HTTP {response.status_code}: "
            f"{response.text[:1000]}"
        )

    return response.json()


async def connect_exness():
    global access_point_cache
    global account_cache

    if access_point_cache and account_cache:
        return account_cache

    api_key = required_env("EXN_API_KEY")
    account_id = required_env("EXN_ACCOUNT_ID")
    private_key = load_signing_key()

    discovery_host = required_env(
        "EXN_DISCOVERY_BASE_URL"
    ).rstrip("/")

    discovery_path = (
        "/v1/trading/access-point?"
        + urlencode({"account_id": account_id})
    )

    discovery_data = await exness_get(
        discovery_host,
        discovery_path,
        api_key,
        private_key
    )

    access_point = discovery_data.get("access_point")

    if not access_point:
        raise RuntimeError(
            "Exness did not return an access point"
        )

    access_point_cache = access_point.rstrip("/")

    account_path = (
        f"/v1/configuration/accounts/"
        f"{account_id}/account"
    )

    account_data = await exness_get(
        access_point_cache,
        account_path,
        api_key,
        private_key
    )

    account_cache = account_data

    return account_cache


@app.get("/")
async def home():
    return {
        "application": "FOREX AI SIGNALS",
        "server": "ONLINE",
        "broker": "EXNESS",
        "permission": "READ_ONLY",
        "trading": False,
        "version": "1.4.0"
    }


@app.get("/health")
async def health():
    credentials = all([
        os.getenv("EXN_API_KEY"),
        os.getenv("EXN_PRIVATE_KEY"),
        os.getenv("EXN_ACCOUNT_ID"),
        os.getenv("EXN_DISCOVERY_BASE_URL")
    ])

    return {
        "status": "OK",
        "server_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "exness_credentials": (
            "PRESENT" if credentials else "MISSING"
        ),
        "market_data": (
            "CONNECTED" if access_point_cache
            else "NOT_TESTED"
        ),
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
            "permission": "READ_ONLY",
            "trading": False,
            "error": str(error)
        }


@app.get("/candles/btc")
async def btc_candles():
    try:
        await connect_exness()

        api_key = required_env("EXN_API_KEY")
        account_id = required_env("EXN_ACCOUNT_ID")
        private_key = load_signing_key()

        start = (
            datetime.now(timezone.utc)
            - timedelta(hours=2)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        params = urlencode({
            "instrument": "BTCUSD",
            "timeframe": "M5",
            "from": start,
            "count": 10,
            "price_type": "bid"
        })

        path = (
            f"/v1/market-data/accounts/"
            f"{account_id}/candles?{params}"
        )

        data = await exness_get(
            access_point_cache,
            path,
            api_key,
            private_key
        )

        candles = data.get("candles", [])

        return {
            "symbol": "BTCUSD",
            "timeframe": "M5",
            "status": (
                "SUCCESS" if candles else "NO_CANDLES"
            ),
            "candles_count": len(candles),
            "candles": candles
        }

    except Exception as error:
        return {
            "symbol": "BTCUSD",
            "timeframe": "M5",
            "status": "FAILED",
            "error": str(error)
        }


@app.get("/signal/{symbol}")
async def signal(symbol: str):
    return {
        "symbol": symbol.upper(),
        "signal": "WAIT",
        "reason": (
            "Verified candle data and the SMC "
            "analysis engine are not connected yet."
        ),
        "execution": False
    }
