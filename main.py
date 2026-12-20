
import os
import re
import json
import base64
import hashlib
import time
import asyncio
import math

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, quote

import httpx
from fastapi import FastAPI, HTTPException

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


APP_VERSION = "1.12.0"

app = FastAPI(title="FOREX AI SIGNALS", version=APP_VERSION)

# --------------------------------------------------
# TIMEFRAMES - PRESERVED
# --------------------------------------------------

TIMEFRAMES = ["W1", "D1", "H4", "H1", "M15", "M5"]

TIMEFRAME_MINUTES = {
    "M5": 5,
    "M15": 15,
    "H1": 60,
    "H4": 240,
    "D1": 1440,
    "W1": 10080
}

TIMEFRAME_CANDLE_COUNTS = {
    "W1": 50,
    "D1": 50,
    "H4": 50,
    "H1": 50,
    "M15": 20,
    "M5": 20
}

MAX_CANDLE_AGE_MULTIPLIER = 2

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

# --------------------------------------------------
# SETTINGS - ORIGINAL VALUES PRESERVED
# --------------------------------------------------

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
        "RETEST",
        "DAILY_LAST_CANDLES"
    ],
    "strategies": {
        "SMC": {
            "enabled": True,
            "independent": True,
            "blocks_new_strategy": False
        },
        "TREND": {
            "enabled": True,
            "method": "MAIN_TREND_WITH_ENTRY_CONFIRMATION",
            "timeframes": TIMEFRAMES,
            "main_direction_timeframes": ["W1", "D1"],
            "entry_confirmation": ["M15", "M5"],
            "monitoring_timeframes": ["H4", "H1"],
            "require_main_trend_agreement": True,
            "require_entry_confirmation": True
        }
    },
    "candle_analysis": {
        "W1": 50,
        "D1": 50,
        "H4": 50,
        "H1": 50,
        "M15": 20,
        "M5": 20,
        "recent_closed_candles": 5,
        "daily_closed_candles": 5
    },
    "basket": {
        "enabled": True,
        "mode": "SIMULATION_ONLY",
        "maximum_positions": 3,
        "lots": [0.02, 0.03, 0.05],
        "initial_stop_loss_pips": 50,
        "stop_adding_if_trend_reverses": True,
        "close_basket_when_net_profit_positive": True
    },
    "profit_protection": {
        "enabled": True,
        "trigger_per_lot": {
            "0.02": 2.0,
            "0.03": 3.0,
            "0.05": 5.0
        },
        "lock_fraction": 0.50,
        "trailing_lock": True
    },
    "capital": {
        "practice_balance": 1000,
        "risk_percent": 1,
        "risk_amount": 10,
        "lot_calculation": "FIXED_SEQUENCE"
    },
    "news_filter": {
        "impact": "HIGH",
        "before_minutes": 15,
        "after_minutes": 15
    },
    "execution": False,
    "execution_mode": "DRY_RUN"
}

# --------------------------------------------------
# CONNECTIONS AND CACHE
# --------------------------------------------------

CONNECTIONS = {
    "REAL": {"access_point": None, "account": None},
    "DEMO": {"access_point": None, "account": None}
}

TIMEFRAME_SCAN_DELAY = 3
RATE_LIMIT_UNTIL = 0
CANDLE_CACHE = {}

CANDLE_CACHE_TTL = {
    "M5": 30,
    "M15": 60,
    "H1": 300,
    "H4": 900,
    "D1": 1800,
    "W1": 3600
}

# --------------------------------------------------
# ENVIRONMENT AND SECURITY
# --------------------------------------------------

def env(name):
    value = os.getenv(name)
    if not value or not value.strip():
        raise RuntimeError(f"Missing environment variable: {name}")
    return value.strip()


def check_variables(names):
    return {
        name: bool(os.environ.get(name, "").strip())
        for name in names
    }


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def load_signing_key(variable):
    raw = env(variable)

    if "BEGIN" in raw:
        key = serialization.load_pem_private_key(
            raw.replace("\\n", "\n").encode(),
            password=None
        )
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError("Private key must be Ed25519")
        return key

    clean = re.sub(r"[^0-9a-fA-F]", "", raw)
    key_bytes = bytes.fromhex(clean)

    if len(key_bytes) == 32:
        return Ed25519PrivateKey.from_private_bytes(key_bytes)

    if len(key_bytes) == 64:
        key = Ed25519PrivateKey.from_private_bytes(key_bytes[:32])
        actual_public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        if actual_public != key_bytes[32:]:
            raise RuntimeError("Public key verification failed")
        return key

    raise RuntimeError("Invalid Ed25519 private key length")


def signed_headers(api_key, private_key, path):
    timestamp = int(time.time() * 1000)
    body_hash = b64url(hashlib.sha256(b"").digest())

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


# --------------------------------------------------
# EXNESS HTTP AND RATE LIMIT PROTECTION
# --------------------------------------------------

async def exness_get(host, path, api_key, private_key):
    global RATE_LIMIT_UNTIL

    now = time.time()

    if now < RATE_LIMIT_UNTIL:
        remaining = int(RATE_LIMIT_UNTIL - now) + 1
        raise RuntimeError(
            f"Exness rate limit cooldown: wait {remaining} seconds"
        )

    headers = signed_headers(api_key, private_key, path)

    async with httpx.AsyncClient(
        timeout=30,
        follow_redirects=True
    ) as client:
        response = await client.get(
            host.rstrip("/") + path,
            headers=headers
        )

    if response.status_code == 429:
        retry_after = response.headers.get("Retry-After")

        try:
            wait_seconds = int(retry_after)
        except (TypeError, ValueError):
            wait_seconds = 60

        wait_seconds = max(wait_seconds, 60)
        RATE_LIMIT_UNTIL = time.time() + wait_seconds

        raise RuntimeError(
            "Exness HTTP 429: REQUEST_RATE_LIMIT. "
            f"Requests paused for {wait_seconds} seconds."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"Exness HTTP {response.status_code}: {response.text[:800]}"
        )

    try:
        return response.json()
    except ValueError:
        raise RuntimeError("Exness returned invalid JSON")


# --------------------------------------------------
# EXNESS ACCOUNT CONNECTION
# --------------------------------------------------

def account_object(data):
    if isinstance(data, dict) and isinstance(data.get("account"), dict):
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
    private_key = load_signing_key(prefix + "PRIVATE_KEY")
    discovery_host = env(prefix + "DISCOVERY_BASE_URL").rstrip("/")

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
        raise RuntimeError("Access point not returned")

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
        cache["account"] = None
        raise RuntimeError("SAFETY BLOCK: Account verification failed")

    if kind == "REAL" and is_demo is not False:
        cache["access_point"] = None
        cache["account"] = None
        raise RuntimeError("REAL account verification failed")

    cache["account"] = account
    return account


# --------------------------------------------------
# INSTRUMENT CONDITIONS
# --------------------------------------------------

async def get_instrument_conditions(kind, symbol):
    if kind not in ("REAL", "DEMO"):
        raise RuntimeError("Invalid account type")

    if not re.fullmatch(r"[A-Z0-9._-]{1,11}", symbol):
        raise RuntimeError("Invalid instrument symbol")

    prefix = account_prefix(kind)
    account_id = env(prefix + "ACCOUNT_ID")
    api_key = env(prefix + "API_KEY")
    private_key = load_signing_key(prefix + "PRIVATE_KEY")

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
        raise RuntimeError("Invalid instrument conditions response")

    return data


# --------------------------------------------------
# CANDLE TIME HELPERS
# --------------------------------------------------

def parse_candle_time(value):
    if isinstance(value, (int, float)):
        timestamp = float(value)
        if timestamp > 100000000000:
            timestamp /= 1000
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)

    if not isinstance(value, str):
        raise ValueError("Invalid candle time")

    text = value.strip()

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    result = datetime.fromisoformat(text)

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


def candle_is_closed(candle, timeframe, now=None):
    if now is None:
        now = datetime.now(timezone.utc)

    candle_time = parse_candle_time(candle["time"])
    duration = timedelta(minutes=TIMEFRAME_MINUTES[timeframe])

    return candle_time + duration <= now


def closed_candles(candles, timeframe):
    now = datetime.now(timezone.utc)

    ordered = sorted(
        candles,
        key=lambda x: parse_candle_time(x["time"])
    )

    return [
        candle for candle in ordered
        if candle_is_closed(candle, timeframe, now)
    ]


def validate_candle_freshness(candles, timeframe):
    if not candles:
        return {"valid": False, "reason": "No candles received"}

    try:
        closed = closed_candles(candles, timeframe)

        if not closed:
            return {
                "valid": False,
                "reason": "No fully closed candles available"
            }

        latest_time = parse_candle_time(closed[-1]["time"])
        now = datetime.now(timezone.utc)
        age_seconds = (now - latest_time).total_seconds()

        timeframe_seconds = TIMEFRAME_MINUTES[timeframe] * 60
        max_age = timeframe_seconds * MAX_CANDLE_AGE_MULTIPLIER

        if age_seconds > max_age:
            return {
                "valid": False,
                "reason": (
                    "Stale market data. "
                    f"Last closed candle age: {int(age_seconds)} seconds."
                ),
                "last_candle_time": latest_time.isoformat(),
                "age_seconds": int(age_seconds),
                "maximum_age_seconds": int(max_age)
            }

        return {
            "valid": True,
            "last_candle_time": latest_time.isoformat(),
            "age_seconds": int(age_seconds),
            "maximum_age_seconds": int(max_age)
        }

    except Exception as error:
        return {
            "valid": False,
            "reason": f"Invalid candle timestamp: {error}"
        }


def normalize_candles(raw_candles):
    if not isinstance(raw_candles, list):
        raise RuntimeError("Invalid candle response: candles must be a list")

    normalized = []
    seen_times = set()

    for item in raw_candles:
        if not isinstance(item, dict):
            continue

        try:
            candle_time = parse_candle_time(item["time"])
            o = float(item["open"])
            h = float(item["high"])
            l = float(item["low"])
            c = float(item["close"])
            volume = float(item.get("volume", 0) or 0)

            values = (o, h, l, c, volume)

            if not all(math.isfinite(x) for x in values):
                continue

            if h < l:
                continue

            if h < max(o, c) or l > min(o, c):
                continue

            time_key = candle_time.isoformat()

            if time_key in seen_times:
                continue

            seen_times.add(time_key)

            normalized.append({
                "time": candle_time.isoformat(),
                "open": o,
                "high": h,
                "low": l,
                "close": c,
                "volume": volume
            })

        except (KeyError, TypeError, ValueError, OverflowError):
            continue

    normalized.sort(key=lambda x: parse_candle_time(x["time"]))
    return normalized


# --------------------------------------------------
# MARKET DATA - CORRECTED HISTORICAL REQUEST
# --------------------------------------------------

async def get_candles(kind, symbol, timeframe, count=100):
    if timeframe not in TIMEFRAME_MINUTES:
        raise RuntimeError("Unsupported timeframe")

    if kind not in ("REAL", "DEMO"):
        raise RuntimeError("Invalid account type")

    if not re.fullmatch(r"[A-Z0-9_]{3,20}", symbol):
        raise RuntimeError("Invalid symbol")

    if not isinstance(count, int) or count < 1 or count > 500:
        raise RuntimeError("Candle count must be between 1 and 500")

    request_count = count + 2

    cache_key = (kind, symbol, timeframe, request_count)
    now_epoch = time.time()

    cached = CANDLE_CACHE.get(cache_key)
    ttl = CANDLE_CACHE_TTL.get(timeframe, 30)

    if cached:
        cache_age = now_epoch - cached["timestamp"]
        cached_candles = cached["candles"]
        cached_freshness = validate_candle_freshness(
            cached_candles,
            timeframe
        )

        if cache_age < ttl and cached_freshness.get("valid"):
            return cached_candles

        CANDLE_CACHE.pop(cache_key, None)

    prefix = account_prefix(kind)
    account_id = env(prefix + "ACCOUNT_ID")
    api_key = env(prefix + "API_KEY")
    private_key = load_signing_key(prefix + "PRIVATE_KEY")

    await connect_account(kind)

    from_time = datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    params = urlencode({
        "instrument": symbol,
        "timeframe": timeframe,
        "from": from_time,
        "count": -request_count,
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

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected Exness candle response")

    raw_candles = data.get("candles")

    if raw_candles is None:
        raise RuntimeError(
            "Exness response does not contain the candles field"
        )

    candles = normalize_candles(raw_candles)

    if not candles:
        raise RuntimeError(
            "Exness returned no valid OHLC candles"
        )

    freshness = validate_candle_freshness(candles, timeframe)

    if freshness.get("valid"):
        CANDLE_CACHE[cache_key] = {
            "timestamp": time.time(),
            "candles": candles
        }
    else:
        CANDLE_CACHE.pop(cache_key, None)

    return candles


# --------------------------------------------------
# CANDLE MOMENTUM ANALYSIS
# --------------------------------------------------

def analyze_last_candles(candles, timeframe, number=5):
    closed = closed_candles(candles, timeframe)
    recent = closed[-number:]

    if len(recent) < number:
        return {
            "status": "INSUFFICIENT_DATA",
            "reason": (
                f"Need {number} closed candles; "
                f"received {len(recent)}"
            ),
            "candles_analyzed": len(recent)
        }

    bullish = 0
    bearish = 0
    doji = 0
    candle_details = []

    for candle in recent:
        o = float(candle["open"])
        h = float(candle["high"])
        l = float(candle["low"])
        c = float(candle["close"])

        body = abs(c - o)
        full_range = max(h - l, 0)

        if c > o:
            direction = "BUY"
            bullish += 1
        elif c < o:
            direction = "SELL"
            bearish += 1
        else:
            direction = "DOJI"
            doji += 1

        body_percent = (
            body / full_range * 100
            if full_range > 0
            else 0
        )

        candle_details.append({
            "time": candle["time"],
            "direction": direction,
            "open": o,
            "high": h,
            "low": l,
            "close": c,
            "body_percent": round(body_percent, 2)
        })

    if bullish > bearish:
        momentum = "BUY"
    elif bearish > bullish:
        momentum = "SELL"
    else:
        momentum = "NEUTRAL"

    return {
        "status": "SUCCESS",
        "candles_analyzed": len(recent),
        "bullish_candles": bullish,
        "bearish_candles": bearish,
        "doji_candles": doji,
        "momentum": momentum,
        "candles": candle_details
    }


# --------------------------------------------------
# SMC ENGINE - USES CLOSED CANDLES
# --------------------------------------------------

def analyze_smc(candles, timeframe="M5"):
    try:
        if timeframe not in TIMEFRAME_MINUTES:
            return {
                "signal": "WAIT",
                "reason": "Unsupported SMC timeframe",
                "confidence_score": 0
            }

        candles = closed_candles(candles, timeframe)

        if len(candles) < 30:
            return {
                "signal": "WAIT",
                "reason": (
                    "Not enough closed candles. "
                    f"Need 30; received {len(candles)}"
                ),
                "confidence_score": 0
            }

        last = candles[-1]
        previous = candles[:-1]

        recent_high = max(
            float(c["high"]) for c in previous[-20:]
        )

        recent_low = min(
            float(c["low"]) for c in previous[-20:]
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

            fvg_buy = float(c["low"]) > float(a["high"])
            fvg_sell = float(c["high"]) < float(a["low"])

        bullish_ob = False
        bearish_ob = False

        if len(candles) >= 5:
            for i in range(len(candles) - 4, 0, -1):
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
            "confidence_score": max(buy_score, sell_score),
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
            "last_candle_time": last["time"],
            "candles_used": len(candles),
            "closed_candles_only": True
        }

    except (KeyError, TypeError, ValueError) as error:
        return {
            "signal": "WAIT",
            "reason": f"Invalid candle data: {error}",
            "confidence_score": 0
        }


# --------------------------------------------------
# EMA
# --------------------------------------------------

def calculate_ema(values, period):
    if len(values) < period:
        return None

    multiplier = 2 / (period + 1)
    ema = sum(values[:period]) / period

    for value in values[period:]:
        ema = value * multiplier + ema * (1 - multiplier)

    return ema


# --------------------------------------------------
# TREND ANALYSIS
# --------------------------------------------------

def analyze_trend_timeframe(candles, timeframe):
    required = TIMEFRAME_CANDLE_COUNTS[timeframe]

    try:
        closed = closed_candles(candles, timeframe)

        if len(closed) < required:
            return {
                "trend": "UNKNOWN",
                "status": "FAILED",
                "reason": (
                    f"Need {required} closed candles; "
                    f"received {len(closed)}"
                )
            }

        selected = closed[-required:]

        freshness = validate_candle_freshness(
            selected,
            timeframe
        )

        if not freshness["valid"]:
            return {
                "trend": "UNKNOWN",
                "status": "FAILED",
                "reason": freshness["reason"],
                "freshness": freshness
            }

        closes = [float(c["close"]) for c in selected]

        if timeframe in ("M15", "M5"):
            fast_period = 9
            slow_period = 20
        else:
            fast_period = 20
            slow_period = 50

        fast_ema = calculate_ema(closes, fast_period)
        slow_ema = calculate_ema(closes, slow_period)
        last_close = closes[-1]

        if fast_ema is None or slow_ema is None:
            return {
                "trend": "UNKNOWN",
                "status": "FAILED",
                "reason": "EMA calculation unavailable"
            }

        if last_close > fast_ema and fast_ema > slow_ema:
            trend = "BUY"
        elif last_close < fast_ema and fast_ema < slow_ema:
            trend = "SELL"
        else:
            trend = "NEUTRAL"

        recent_analysis = analyze_last_candles(
            selected,
            timeframe,
            5
        )

        return {
            "trend": trend,
            "status": "SUCCESS",
            "close": last_close,
            "ema_fast": round(fast_ema, 8),
            "ema_slow": round(slow_ema, 8),
            "ema_fast_period": fast_period,
            "ema_slow_period": slow_period,
            "candles_count": len(selected),
            "last_candle_time": selected[-1]["time"],
            "freshness": freshness,
            "last_five_candles": recent_analysis
        }

    except Exception as error:
        return {
            "trend": "UNKNOWN",
            "status": "FAILED",
            "reason": str(error)
        }


# --------------------------------------------------
# DAILY CHART ANALYSIS
# --------------------------------------------------

async def analyze_daily_chart(symbol):
    candles = await get_candles("DEMO", symbol, "D1", 50)
    closed = closed_candles(candles, "D1")

    if len(closed) < 50:
        return {
            "status": "FAILED",
            "signal": "WAIT",
            "reason": (
                f"Need 50 closed daily candles; "
                f"received {len(closed)}"
            )
        }

    selected = closed[-50:]
    freshness = validate_candle_freshness(selected, "D1")

    if not freshness["valid"]:
        return {
            "status": "FAILED",
            "signal": "WAIT",
            "reason": freshness["reason"],
            "freshness": freshness
        }

    trend = analyze_trend_timeframe(selected, "D1")
    recent = analyze_last_candles(selected, "D1", 5)

    return {
        "status": "SUCCESS",
        "timeframe": "D1",
        "candles_used_for_trend": 50,
        "trend": trend,
        "last_five_daily_candles": recent,
        "last_closed_candle_time": selected[-1]["time"],
        "freshness": freshness
    }


# --------------------------------------------------
# MAIN TREND WITH ENTRY CONFIRMATION
#
# W1 + D1 = MAIN MARKET DIRECTION
# M15 + M5 = ENTRY CONFIRMATION
# H4 + H1 = MONITORING ONLY
# SMC IS INDEPENDENT
# --------------------------------------------------

async def analyze_multi_timeframe_trend(symbol):
    results = {}

    scan_started = datetime.now(timezone.utc).isoformat()

    for index, tf in enumerate(TIMEFRAMES):
        if index > 0:
            await asyncio.sleep(TIMEFRAME_SCAN_DELAY)

        try:
            count = TIMEFRAME_CANDLE_COUNTS[tf]

            candles = await get_candles(
                "DEMO",
                symbol,
                tf,
                count
            )

            analysis = analyze_trend_timeframe(candles, tf)
            results[tf] = analysis

        except Exception as error:
            error_text = str(error)

            results[tf] = {
                "trend": "UNKNOWN",
                "status": "FAILED",
                "reason": error_text
            }

            if (
                "429" in error_text
                or "rate limit" in error_text.lower()
            ):
                for remaining_tf in TIMEFRAMES[index + 1:]:
                    results[remaining_tf] = {
                        "trend": "UNKNOWN",
                        "status": "SKIPPED",
                        "reason": "Exness rate limit protection"
                    }
                break

    # Main direction
    w1 = results.get("W1", {}).get("trend")
    d1 = results.get("D1", {}).get("trend")

    # Entry confirmation
    m15 = results.get("M15", {}).get("trend")
    m5 = results.get("M5", {}).get("trend")

    # Monitoring only
    h4 = results.get("H4", {}).get("trend")
    h1 = results.get("H1", {}).get("trend")

    # Only W1, D1, M15 and M5 are required for entry.
    # H4 and H1 do not block the entry decision.
    core_timeframes = ["W1", "D1", "M15", "M5"]

    core_data_valid = all(
        results.get(tf, {}).get("status") == "SUCCESS"
        and results.get(tf, {}).get("freshness", {}).get("valid") is True
        for tf in core_timeframes
    )

    successful_frames = sum(
        1 for x in results.values()
        if x.get("status") == "SUCCESS"
    )

    buy_count = sum(
        1 for x in results.values()
        if x.get("trend") == "BUY"
    )

    sell_count = sum(
        1 for x in results.values()
        if x.get("trend") == "SELL"
    )

    main_direction = "NEUTRAL"
    signal = "WAIT"

    if not core_data_valid:
        reason = (
            "Core timeframe data incomplete or stale. "
            "Waiting for valid W1, D1, M15 and M5 data."
        )

    elif w1 not in ("BUY", "SELL") or d1 not in ("BUY", "SELL"):
        reason = (
            "Main market direction is unclear. "
            "W1 and D1 must both confirm BUY or SELL."
        )

    elif w1 != d1:
        reason = (
            "W1 and D1 disagree. "
            "No entry until the main market direction is aligned."
        )

    else:
        main_direction = w1

        if m15 != main_direction or m5 != main_direction:
            reason = (
                f"Main direction is {main_direction}, "
                "but M15 and M5 have not both confirmed it."
            )

        else:
            signal = main_direction
            reason = (
                f"Main market direction confirmed: {main_direction}. "
                "W1 and D1 agree, and M15 and M5 confirm entry."
            )

    return {
        "signal": signal,
        "reason": reason,

        "strategy_method": "MAIN_TREND_WITH_ENTRY_CONFIRMATION",

        "scan_started": scan_started,
        "scan_completed": datetime.now(timezone.utc).isoformat(),
        "scan_interval_seconds": TIMEFRAME_SCAN_DELAY,
        "scan_order": TIMEFRAMES,

        "successful_timeframes": successful_frames,
        "total_timeframes": len(TIMEFRAMES),

        "buy_timeframes": buy_count,
        "sell_timeframes": sell_count,

        "core_data_valid": core_data_valid,

        "main_market_direction": {
            "W1": w1,
            "D1": d1,
            "confirmed_direction": main_direction,
            "agreement": (
                w1 == d1 and w1 in ("BUY", "SELL")
            )
        },

        "entry_confirmation": {
            "M15": m15,
            "M5": m5,
            "confirmed": (
                m15 == main_direction
                and m5 == main_direction
                and main_direction in ("BUY", "SELL")
            )
        },

        "monitoring_timeframes": {
            "H4": h4,
            "H1": h1,
            "affect_entry_decision": False
        },

        "timeframes": results
    }


# --------------------------------------------------
# COMBINED ANALYSIS
# TREND DOES NOT REQUIRE SMC
# --------------------------------------------------

def combine_strategies(trend, smc):
    trend_signal = trend.get("signal", "WAIT")
    smc_signal = smc.get("signal", "WAIT")

    final_signal = trend_signal

    if trend_signal == "WAIT":
        reason = "Trend strategy has not confirmed an entry"
    elif smc_signal == trend_signal:
        reason = (
            "Trend strategy confirmed; "
            "SMC independently agrees"
        )
    elif smc_signal in ("BUY", "SELL"):
        reason = (
            "Trend strategy confirmed independently; "
            "SMC does not agree"
        )
    else:
        reason = (
            "Trend strategy confirmed independently; "
            "SMC conditions are not required"
        )

    return {
        "signal": final_signal,
        "reason": reason,
        "trend_signal": trend_signal,
        "smc_signal": smc_signal,
        "smc_required": False,
        "smc_agreement": (
            smc_signal == trend_signal
            if trend_signal in ("BUY", "SELL")
            else False
        ),
        "execution": False,
        "mode": "DRY_RUN"
    }


# --------------------------------------------------
# LOT AND PROFIT PROTECTION PREVIEW
# --------------------------------------------------

def get_lot_sequence():
    return [0.02, 0.03, 0.05]


def profit_protection_preview(lot, maximum_profit):
    lot_key = f"{float(lot):.2f}"

    triggers = SETTINGS["profit_protection"]["trigger_per_lot"]
    trigger = triggers.get(lot_key)

    if trigger is None:
        return {
            "status": "UNSUPPORTED_LOT",
            "lot": lot
        }

    maximum_profit = float(maximum_profit)

    if maximum_profit < trigger:
        return {
            "status": "NOT_TRIGGERED",
            "lot": lot,
            "trigger_profit_usd": trigger,
            "maximum_profit_usd": maximum_profit,
            "locked_profit_usd": 0
        }

    locked = maximum_profit * 0.50

    return {
        "status": "PROTECTION_ACTIVE",
        "lot": lot,
        "trigger_profit_usd": trigger,
        "maximum_profit_usd": round(maximum_profit, 2),
        "locked_profit_usd": round(locked, 2),
        "rule": "50_PERCENT_OF_MAXIMUM_PROFIT"
    }


def risk_preview(balance, risk_percent):
    risk_amount = balance * risk_percent / 100

    return {
        "balance": balance,
        "risk_percent": risk_percent,
        "maximum_target_loss": round(risk_amount, 2),
        "lot_size": None,
        "status": "FIXED_LOT_SEQUENCE",
        "note": (
            "The configured sequence is 0.02, 0.03, 0.05. "
            "No automatic order is sent."
        )
    }


# --------------------------------------------------
# GENERAL ENDPOINTS
# --------------------------------------------------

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
        "server_time": datetime.now(timezone.utc).isoformat(),
        "real_variable_checks": real_checks,
        "practice_variable_checks": practice_checks,
        "real_credentials": all(real_checks.values()),
        "practice_credentials": all(practice_checks.values()),
        "execution": False
    }


@app.get("/settings")
async def settings():
    return SETTINGS


# --------------------------------------------------
# BROKER ENDPOINTS
# --------------------------------------------------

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
            "account_verified": account.get("is_demo") is False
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
            "account_verified": account.get("is_demo") is True,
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


# --------------------------------------------------
# INSTRUMENT ENDPOINT
# --------------------------------------------------

@app.get("/practice/instrument/{symbol}")
async def practice_instrument(symbol: str):
    try:
        symbol = symbol.upper()
        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("Account verification failed")

        conditions = await get_instrument_conditions("DEMO", symbol)

        return {
            "broker": "EXNESS",
            "account": "PRACTICE",
            "account_verified": True,
            "symbol": symbol,
            "instrument_conditions": conditions,
            "lot_sequence": get_lot_sequence(),
            "lot_calculation": {
                "status": "NOT_CALCULATED",
                "reason": "Monetary tick value has not been verified."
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


# --------------------------------------------------
# PRACTICE CANDLE ENDPOINT
# --------------------------------------------------

@app.get("/practice/candles/{symbol}")
async def practice_candles_endpoint(
    symbol: str,
    timeframe: str = "M5",
    count: int = 100
):
    try:
        if count < 5 or count > 500:
            raise HTTPException(
                status_code=400,
                detail="Count must be between 5 and 500"
            )

        symbol = symbol.upper()
        timeframe = timeframe.upper()

        if timeframe not in TIMEFRAME_MINUTES:
            raise HTTPException(
                status_code=400,
                detail="Unsupported timeframe"
            )

        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("DEMO verification failed")

        candles = await get_candles(
            "DEMO",
            symbol,
            timeframe,
            count
        )

        freshness = validate_candle_freshness(candles, timeframe)

        return {
            "symbol": symbol,
            "timeframe": timeframe,
            "account": "PRACTICE",
            "status": "SUCCESS" if candles else "NO_CANDLES",
            "candles_count": len(candles),
            "candles": candles,
            "freshness": freshness,
            "execution": False,
            "mode": "DRY_RUN"
        }

    except HTTPException:
        raise

    except Exception as error:
        return {
            "status": "FAILED",
            "error": str(error),
            "execution": False
        }


# --------------------------------------------------
# REAL CANDLE ENDPOINT
# --------------------------------------------------

@app.get("/candles/{symbol}")
async def candles_endpoint(
    symbol: str,
    timeframe: str = "M5",
    count: int = 100
):
    try:
        if count < 5 or count > 500:
            raise HTTPException(
                status_code=400,
                detail="Count must be between 5 and 500"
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
            "status": "SUCCESS" if candles else "NO_CANDLES",
            "candles_count": len(candles),
            "candles": candles,
            "freshness": validate_candle_freshness(candles, timeframe)
        }

    except HTTPException:
        raise

    except Exception as error:
        return {
            "status": "FAILED",
            "error": str(error)
        }


# --------------------------------------------------
# REAL SMC ANALYSIS
# --------------------------------------------------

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

        analysis = analyze_smc(candles, timeframe)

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


# --------------------------------------------------
# PRACTICE SMC ENDPOINT
# --------------------------------------------------

@app.get("/practice/analyze/{symbol}")
async def practice_analyze_endpoint(
    symbol: str,
    timeframe: str = "M5"
):
    try:
        symbol = symbol.upper()
        timeframe = timeframe.upper()

        if timeframe not in TIMEFRAME_MINUTES:
            raise RuntimeError("Unsupported timeframe")

        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("Account verification failed")

        candles = await get_candles(
            "DEMO",
            symbol,
            timeframe,
            100
        )

        analysis = analyze_smc(candles, timeframe)

        return {
            "symbol": symbol,
            "timeframe": timeframe,
            "account": "PRACTICE",
            "account_verified": True,
            "strategy": "SMC",
            "analysis": analysis,
            "execution": False,
            "mode": "DRY_RUN",
            "message": "SMC analysis only. No trading order was sent."
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "account": "PRACTICE",
            "signal": "WAIT",
            "execution": False,
            "error": str(error)
        }


# --------------------------------------------------
# DAILY CHART ENDPOINT
# --------------------------------------------------

@app.get("/practice/daily/{symbol}")
async def practice_daily_endpoint(symbol: str):
    try:
        symbol = symbol.upper()
        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("Account verification failed")

        daily = await analyze_daily_chart(symbol)

        return {
            "application": "FOREX AI SIGNALS",
            "version": APP_VERSION,
            "symbol": symbol,
            "account": "PRACTICE",
            "account_verified": True,
            "daily_analysis": daily,
            "execution": False,
            "mode": "DRY_RUN"
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "account": "PRACTICE",
            "status": "FAILED",
            "signal": "WAIT",
            "execution": False,
            "error": str(error)
        }


# --------------------------------------------------
# INDEPENDENT TREND ENDPOINT
# --------------------------------------------------

@app.get("/practice/trend/{symbol}")
async def practice_trend_endpoint(symbol: str):
    try:
        symbol = symbol.upper()
        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("Account verification failed")

        trend = await analyze_multi_timeframe_trend(symbol)

        return {
            "symbol": symbol,
            "account": "PRACTICE",
            "account_verified": True,
            "strategy": "MAIN_TREND_WITH_ENTRY_CONFIRMATION",
            "analysis": trend,
            "smc_required": False,
            "execution": False,
            "mode": "DRY_RUN"
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "account": "PRACTICE",
            "signal": "WAIT",
            "execution": False,
            "error": str(error)
        }


# --------------------------------------------------
# COMBINED STRATEGY ENDPOINT
# --------------------------------------------------

@app.get("/practice/strategy/{symbol}")
async def practice_strategy_endpoint(symbol: str):
    try:
        symbol = symbol.upper()
        account = await connect_account("DEMO")

        if account.get("is_demo") is not True:
            raise RuntimeError("Account verification failed")

        trend = await analyze_multi_timeframe_trend(symbol)
        daily = await analyze_daily_chart(symbol)

        # SMC needs at least 30 closed candles.
        # Request 32 to allow excluding the currently open candle.
        smc_candles = await get_candles(
            "DEMO",
            symbol,
            "M5",
            32
        )

        smc = analyze_smc(smc_candles, "M5")

        combined = combine_strategies(trend, smc)

        return {
            "application": "FOREX AI SIGNALS",
            "version": APP_VERSION,
            "symbol": symbol,
            "account": "PRACTICE",
            "account_verified": True,
            "final_signal": combined,
            "trend_strategy": trend,
            "daily_chart": daily,
            "smc_strategy": smc,
            "smc_is_mandatory": False,
            "lot_sequence": get_lot_sequence(),
            "basket_settings": SETTINGS["basket"],
            "profit_protection_settings": SETTINGS["profit_protection"],
            "execution": False,
            "mode": "DRY_RUN",
            "message": (
                "W1 and D1 define the main market direction. "
                "M15 and M5 must confirm the same direction. "
                "H4 and H1 are monitoring timeframes only. "
                "SMC remains independent and is not mandatory. "
                "No trading order was sent."
            )
        }

    except Exception as error:
        return {
            "symbol": symbol.upper(),
            "account": "PRACTICE",
            "signal": "WAIT",
            "execution": False,
            "mode": "DRY_RUN",
            "error": str(error)
        }


# --------------------------------------------------
# PROFIT PROTECTION CALCULATOR
# --------------------------------------------------

@app.get("/practice/profit-protection")
async def practice_profit_protection(
    lot: float = 0.02,
    maximum_profit: float = 2.0
):
    try:
        if round(lot, 2) not in (0.02, 0.03, 0.05):
            raise HTTPException(
                status_code=400,
                detail="Allowed lots: 0.02, 0.03, 0.05"
            )

        if maximum_profit < 0:
            raise HTTPException(
                status_code=400,
                detail="Profit cannot be negative"
            )

        result = profit_protection_preview(lot, maximum_profit)

        return {
            "account": "PRACTICE",
            "lot": lot,
            "profit_protection": result,
            "execution": False,
            "mode": "DRY_RUN"
        }

    except HTTPException:
        raise

    except Exception as error:
        return {
            "status": "FAILED",
            "error": str(error),
            "execution": False
        }


# --------------------------------------------------
# SIGNAL ENDPOINT
# --------------------------------------------------

@app.get("/signal/{symbol}")
async def signal(symbol: str):
    return {
        "symbol": symbol.upper(),
        "signal": "WAIT",
        "reason": (
            "Use /practice/strategy/{symbol} "
            "for combined DEMO analysis."
        ),
        "execution": False,
        "mode": "DRY_RUN"
    }


# --------------------------------------------------
# RATE LIMIT STATUS
# --------------------------------------------------

@app.get("/practice/rate-limit")
async def practice_rate_limit():
    remaining = max(
        0,
        int(RATE_LIMIT_UNTIL - time.time())
    )

    return {
        "account": "PRACTICE",
        "rate_limit_active": remaining > 0,
        "remaining_wait_seconds": remaining,
        "scan_interval_seconds": TIMEFRAME_SCAN_DELAY,
        "execution": False,
        "mode": "DRY_RUN"
    }
