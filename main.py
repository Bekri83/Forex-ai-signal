
import os
import re
import json
import base64
import hashlib
import time

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, quote

import httpx
from fastapi import FastAPI, HTTPException

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


APP_VERSION = "1.7.0"

app = FastAPI(
    title="FOREX AI SIGNALS",
    version=APP_VERSION
)

TIMEFRAMES = ["MN1", "W1", "D1", "H4", "H1", "M15", "M5"]

TIMEFRAME_MINUTES = {
    "M5": 5,
    "M15": 15,
    "H1": 60,
    "H4": 240,
    "D1": 1440,
    "W1": 10080,
    "MN1": 43200
}

REAL_VARIABLES = [
    "EXN_API_KEY",
    "EXN_PRIVATE_KEY",
    "EXN_ACCOUNT_ID",
    "EXN_DISCOVERY_BASE_URL"
]

PRACTICE_VARIABLES = [
    "EXN_DEMO_API_KEY",
    "EXN_DEMO_PRIVATE_KEY",
    "EXN_DEMO_ACCOUNT_ID",
    "EXN_DEMO_DISCOVERY_BASE_URL"
]

SETTINGS = {
    "markets": {
        "gold": ["XAUUSD"],
        "forex": "ALL_PAIRS",
        "crypto": ["BTCUSD"]
    },
    "timeframes": TIMEFRAMES,
    "analysis": [
        "LIQUIDITY",
        "BOS",
        "CHOCH",
        "ORDER_BLOCK",
        "FVG",
        "RETEST"
    ],
    "capital": {
        "practice_balance": 1000,
        "risk_percent": 1,
        "risk_amount": 10,
        "lot_calculation": "WAITING_FOR_VERIFIED_TICK_VALUE"
    },
    "news_filter": {
        "impact": "HIGH",
        "before_minutes": 15,
        "after_minutes": 15
    },
    "execution": False,
    "execution_mode": "DRY_RUN"
}

CONNECTIONS = {
    "REAL": {
        "access_point": None,
        "account": None
    },
    "DEMO": {
        "access_point": None,
        "account": None
    }
}


def env(name):
    value = os.getenv(name)

    if not value or not value.strip():
        raise RuntimeError(
            f"Missing environment variable: {name}"
        )

    return value.strip()


def check_variables(names):
    return {
        name: bool(
            os.environ.get(name, "").strip()
        )
        for name in names
    }


def b64url(data):
    return base64.urlsafe_b64encode(
        data
    ).decode().rstrip("=")


def load_signing_key(variable):
    raw = env(variable)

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

    clean = re.sub(
        r"[^0-9a-fA-F]",
        "",
        raw
    )

    key_bytes = bytes.fromhex(clean)

    if len(key_bytes) == 32:
        return Ed25519PrivateKey.from_private_bytes(
            key_bytes
        )

    if len(key_bytes) == 64:
        key = Ed25519PrivateKey.from_private_bytes(
            key_bytes[:32]
        )

        actual_public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

        if actual_public != key_bytes[32:]:
            raise RuntimeError(
                "Public key verification failed"
            )

        return key

    raise RuntimeError(
        "Invalid Ed25519 private key length"
    )


def signed_headers(api_key, private_key, path):
    timestamp = int(time.time() * 1000)

    body_hash = b64url(
        hashlib.sha256(b"").digest()
    )

    payload = {
        "api_key": api_key,
        "idempotency_key": "",
        "timestamp": timestamp,
        "sign_version": 1,
        "method": "GET",
        "path": path,
        "body_hash": body_hash
    }

    payload_bytes = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode()

    signature = private_key.sign(payload_bytes)

    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": "",
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload_bytes),
        "EXN-SIGN": b64url(signature),
        "Accept": "application/json",
        "User-Agent": f"FOREX-AI-SIGNALS/{APP_VERSION}"
    }


async def exness_get(host, path, api_key, private_key):
    headers = signed_headers(
        api_key,
        private_key,
        path
    )

    async with httpx.AsyncClient(
        timeout=30,
        follow_redirects=True
    ) as client:

        response = await client.get(
            host.rstrip("/") + path,
            headers=headers
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"Exness HTTP {response.status_code}: "
            f"{response.text[:800]}"
        )

    return response.json()


def account_object(data):
    if (
        isinstance(data, dict)
        and isinstance(data.get("account"), dict)
    ):
        return data["account"]

    return data


def account_prefix(kind):
    if kind == "REAL":
        return "EXN_"

    if kind == "DEMO":
        return "EXN_DEMO_"

    raise RuntimeError("Invalid account type")


async def connect_account(kind):
    if kind not in ("REAL", "DEMO"):
        raise RuntimeError("Invalid account type")

    cache = CONNECTIONS[kind]

    if cache["access_point"] and cache["account"]:
        return cache["account"]

    prefix = account_prefix(kind)

    api_key = env(prefix + "API_KEY")
    account_id = env(prefix + "ACCOUNT_ID")

    private_key = load_signing_key(
        prefix + "PRIVATE_KEY"
    )

    discovery_host = env(
        prefix + "DISCOVERY_BASE_URL"
    ).rstrip("/")

    discovery_path = (
        "/v1/trading/access-point?"
        + urlencode({"account_id": account_id})
    )

    discovery = await exness_get(
        discovery_host,
        discovery_path,
        api_key,
        private_key
    )

    access_point = discovery.get("access_point")

    if not access_point:
        raise RuntimeError(
            "Access point not returned"
        )

    cache["access_point"] = access_point.rstrip("/")

    account_path = (
        f"/v1/configuration/accounts/{account_id}/account"
    )

    result = await exness_get(
        cache["access_point"],
        account_path,
        api_key,
        private_key
    )

    account = account_object(result)

    is_demo = account.get("is_demo")

    if kind == "DEMO" and is_demo is not True:
        cache["access_point"] = None

        raise RuntimeError(
            "SAFETY BLOCK: Account verification failed"
        )

    if kind == "REAL" and is_demo is not False:
        cache["access_point"] = None

        raise RuntimeError(
            "REAL account verification failed"
        )

    cache["account"] = account

    return account


async def get_instrument_conditions(kind, symbol):
    if kind not in ("REAL", "DEMO"):
        raise RuntimeError("Invalid account type")

    if not re.fullmatch(
        r"[A-Z0-9._-]{1,11}",
        symbol
    ):
        raise RuntimeError("Invalid instrument symbol")

    prefix = account_prefix(kind)

    account_id = env(prefix + "ACCOUNT_ID")
    api_key = env(prefix + "API_KEY")

    private_key = load_signing_key(
        prefix + "PRIVATE_KEY"
    )

    await connect_account(kind)

    encoded_symbol = quote(symbol, safe="")

    path = (
        f"/v1/configuration/accounts/{account_id}"
        f"/instruments/{encoded_symbol}/conditions"
    )

    data = await exness_get(
        CONNECTIONS[kind]["access_point"],
        path,
        api_key,
        private_key
    )

    if not isinstance(data, dict):
        raise RuntimeError(
            "Invalid instrument conditions response"
        )

    return data


async def get_candles(kind, symbol, timeframe, count=100):
    if timeframe not in TIMEFRAME_MINUTES:
        raise RuntimeError("Unsupported timeframe")

    if not re.fullmatch(
        r"[A-Z0-9_]{3,20}",
        symbol
    ):
        raise RuntimeError("Invalid symbol")

    prefix = account_prefix(kind)

    account_id = env(prefix + "ACCOUNT_ID")
    api_key = env(prefix + "API_KEY")

    private_key = load_signing_key(
        prefix + "PRIVATE_KEY"
    )

    await connect_account(kind)

    minutes = TIMEFRAME_MINUTES[timeframe]
    period = minutes * count * 2

    start = (
        datetime.now(timezone.utc)
        - timedelta(minutes=period)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    params = urlencode({
        "instrument": symbol,
        "timeframe": timeframe,
        "from": start,
        "count": count,
        "price_type": "bid"
    })

    path = (
        f"/v1/market-data/accounts/{account_id}/candles?"
        f"{params}"
    )

    data = await exness_get(
        CONNECTIONS[kind]["access_point"],
        path,
        api_key,
        private_key
    )

    candles = data.get("candles", [])

    if not isinstance(candles, list):
        raise RuntimeError("Invalid candle response")

    return candles


def analyze_smc(candles):
    if len(candles) < 30:
        return {
            "signal": "WAIT",
            "reason": "Not enough candles",
            "confidence": 0
        }

    try:
        candles = sorted(
            candles,
            key=lambda x: x["time"]
        )

        last = candles[-1]
        previous = candles[:-1]

        recent_high = max(
            float(c["high"])
            for c in previous[-20:]
        )

        recent_low = min(
            float(c["low"])
            for c in previous[-20:]
        )

        last_high = float(last["high"])
        last_low = float(last["low"])
        last_close = float(last["close"])

        liquidity_buy = (
            last_low < recent_low
            and last_close > recent_low
        )

        liquidity_sell = (
            last_high > recent_high
            and last_close < recent_high
        )

        bos_buy = last_close > recent_high
        bos_sell = last_close < recent_low

        fvg_buy = False
        fvg_sell = False

        if len(candles) >= 3:
            a = candles[-3]
            c = candles[-1]

            fvg_buy = (
                float(c["low"]) > float(a["high"])
            )

            fvg_sell = (
                float(c["high"]) < float(a["low"])
            )

        bullish_ob = False
        bearish_ob = False

        if len(candles) >= 5:
            for i in range(
                len(candles) - 4,
                0,
                -1
            ):
                current = candles[i]
                following = candles[i + 1]

                current_open = float(current["open"])
                current_close = float(current["close"])
                next_close = float(following["close"])

                if (
                    current_close < current_open
                    and next_close > float(current["high"])
                ):
                    bullish_ob = True

                if (
                    current_close > current_open
                    and next_close < float(current["low"])
                ):
                    bearish_ob = True

        buy_score = sum([
            liquidity_buy,
            bos_buy,
            fvg_buy,
            bullish_ob
        ])

        sell_score = sum([
            liquidity_sell,
            bos_sell,
            fvg_sell,
            bearish_ob
        ])

        signal = "WAIT"
        reason = "SMC conditions not confirmed"

        if buy_score >= 3 and buy_score > sell_score:
            signal = "BUY"
            reason = "Bullish SMC conditions detected"

        elif sell_score >= 3 and sell_score > buy_score:
            signal = "SELL"
            reason = "Bearish SMC conditions detected"

        return {
            "signal": signal,
            "reason": reason,
            "confidence_score": max(
                buy_score,
                sell_score
            ),
            "buy_score": buy_score,
            "sell_score": sell_score,
            "liquidity_sweep": {
                "bullish": liquidity_buy,
                "bearish": liquidity_sell
            },
            "bos": {
                "bullish": bos_buy,
                "bearish": bos_sell
            },
            "fvg": {
                "bullish": fvg_buy,
                "bearish": fvg_sell
            },
            "order_block": {
                "bullish": bullish_ob,
                "bearish": bearish_ob
            },
            "last_close": last_close,
            "last_candle_time": last["time"]
        }

    except (
        KeyError,
        TypeError,
        ValueError
    ) as error:

        return {
            "signal": "WAIT",
            "reason": f"Invalid candle data: {error}",
            "confidence_score": 0
        }


def risk_preview(balance, risk_percent):
    risk_amount = balance * risk_percent / 100

    return {
        "balance": balance,
        "risk_percent": risk_percent,
        "maximum_target_loss": round(
            risk_amount,
            2
        ),
        "lot_size": None,
        "status": "WAITING_FOR_VERIFIED_TICK_VALUE",
        "note": (
            "Lot calculation is disabled until verified "
            "tick value and contract specifications are available."
        )
    }


@app.get("/")
async def home():
    return {
        "application": "FOREX AI SIGNALS",
        "version": APP_VERSION,
        "server": "ONLINE",
        "real_account": "READ_ONLY",
        "practice_account": "SEPARATE",
        "execution": False,
        "mode": "DRY_RUN"
    }


@app.get("/health")
async def health():
    real_checks = check_variables(REAL_VARIABLES)
    practice_checks = check_variables(PRACTICE_VARIABLES)

    return {
        "status": "OK",
        "version": APP_VERSION,
        "server_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "real_variable_checks": real_checks,
        "practice_variable_checks": practice_checks,
        "real_credentials": all(
            real_checks.values()
        ),
        "practice_credentials": all(
            practice_checks.values()
        ),
        "execution": False
    }


@app.get("/settings")
async def settings():
    return SETTINGS


@app.get("/broker")
async def real_broker():
    try:
        account = await connect_account("REAL")

        return {
            "broker": "EXNESS",
            "connection": "CONNECTED",
            "account_type": "REAL",
            "permission": "READ_ONLY",
            "trading": False,
            "account_verified": (
                account.get("is_demo") is False
            )
        }

    except Exception as error:
        return {
            "broker": "EXNESS",
            "connection": "FAILED",
            "trading": False,
            "error": str(error)
        }


@app.get("/practice/broker")
async def practice_broker():
    try:
        account = await connect_account("DEMO")

        return {
            "broker": "EXNESS",
            "connection": "CONNECTED",
            "account_type": "PRACTICE",
            "account_verified": (
                account.get("is_demo") is True
            ),
            "execution": False,
            "mode": "DRY_RUN"
        }

    except Exception as error:
        return {
            "broker": "EXNESS",
            "connection": "FAILED",
            "account_type": "PRACTICE",
            "execution": False,
            "error": str(error)
        }


@app.get("/practice/instrument/{symbol}")
async def practice_instrument(symbol: str):
    try:
        symbol = symbol.upper()

        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError(
                "Account verification failed"
            )

        conditions = await get_instrument_conditions(
            "DEMO",
            symbol
        )

        return {
            "broker": "EXNESS",
            "account": "PRACTICE",
            "account_verified": True,
            "symbol": symbol,
            "instrument_conditions": conditions,
            "lot_calculation": {
                "status": "NOT_CALCULATED",
                "lot_size": None,
                "reason": (
                    "Instrument conditions alone do not "
                    "confirm monetary tick value."
                )
            },
            "execution": False,
            "mode": "DRY_RUN"
        }

    except Exception as error:
        return {
            "broker": "EXNESS",
            "account": "PRACTICE",
            "symbol": symbol.upper(),
            "status": "FAILED",
            "execution": False,
            "error": str(error)
        }


@app.get("/candles/{symbol}")
async def candles_endpoint(
    symbol: str,
    timeframe: str = "M5",
    count: int = 100
):
    try:
        if count < 30 or count > 500:
            raise HTTPException(
                status_code=400,
                detail="Count must be between 30 and 500"
            )

        symbol = symbol.upper()
        timeframe = timeframe.upper()

        candles = await get_candles(
            "REAL",
            symbol,
            timeframe,
            count
        )

        return {
            "symbol": symbol,
            "timeframe": timeframe,
            "status": (
                "SUCCESS"
                if candles
                else "NO_CANDLES"
            ),
            "candles_count": len(candles),
            "candles": candles
        }

    except HTTPException:
        raise

    except Exception as error:
        return {
            "status": "FAILED",
            "error": str(error)
        }


@app.get("/analyze/{symbol}")
async def analyze_endpoint(
    symbol: str,
    timeframe: str = "M5"
):
    try:
        symbol = symbol.upper()
        timeframe = timeframe.upper()

        candles = await get_candles(
            "REAL",
            symbol,
            timeframe,
            100
        )

        analysis = analyze_smc(candles)

        return {
            "symbol": symbol,
            "timeframe": timeframe,
            "analysis": analysis,
            "execution": False,
            "mode": "ANALYSIS_ONLY"
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "signal": "WAIT",
            "error": str(error),
            "execution": False
        }


@app.get("/practice/analyze/{symbol}")
async def practice_analyze_endpoint(
    symbol: str,
    timeframe: str = "M5"
):
    try:
        symbol = symbol.upper()
        timeframe = timeframe.upper()

        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError(
                "Account verification failed"
            )

        candles = await get_candles(
            "DEMO",
            symbol,
            timeframe,
            100
        )

        analysis = analyze_smc(candles)

        capital = risk_preview(1000, 1)

        return {
            "symbol": symbol,
            "timeframe": timeframe,
            "account": "PRACTICE",
            "account_verified": True,
            "analysis": analysis,
            "risk_management": capital,
            "execution": False,
            "mode": "DRY_RUN",
            "message": (
                "Analysis only. No trading order was sent."
            )
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "account": "PRACTICE",
            "signal": "WAIT",
            "execution": False,
            "error": str(error)
        }


@app.get("/signal/{symbol}")
async def signal(symbol: str):
    return {
        "symbol": symbol.upper(),
        "signal": "WAIT",
        "reason": "Use /analyze/{symbol} for market analysis",
        "execution": False
    }
