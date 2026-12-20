
from fastapi import FastAPI, HTTPException
from datetime import datetime, timezone

app = FastAPI(
    title="FOREX AI SIGNALS",
    version="1.0.0",
    description="Exness Demo - Read Only"
)

TIMEFRAMES = [
    "MN1",
    "W1",
    "D1",
    "H4",
    "H1",
    "M15",
    "M5"
]

MARKETS = {
    "gold": ["XAUUSD"],
    "forex": "ALL_PAIRS"
}


@app.get("/")
def home():
    return {
        "application": "FOREX AI SIGNALS",
        "server": "ONLINE",
        "broker": "EXNESS",
        "account": "DEMO",
        "permission": "READ_ONLY",
        "trading": False,
        "version": "1.0.0"
    }


@app.get("/health")
def health():
    return {
        "status": "OK",
        "server_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "market_data": "NOT_CONNECTED"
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
        "execution": False
    }


@app.get("/signal/{symbol}")
def get_signal(symbol: str):

    symbol = symbol.upper()

    if len(symbol) > 20:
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
        "reason": "Waiting for verified live prices",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }


@app.get("/broker")
def broker():
    return {
        "broker": "EXNESS",
        "account": "DEMO",
        "connection": "NOT_CONNECTED",
        "permission": "READ_ONLY"
    }
