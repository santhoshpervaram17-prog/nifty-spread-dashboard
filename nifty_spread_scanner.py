#!/usr/bin/env python3
"""
Nifty 50 Hedged Credit Spread & Delta-OI Wall Scanner (FYERS API v3)
Supports Automated TOTP Login, JSON export for GitHub Pages Dashboard,
5-Minute Watch Loop, and Telegram/Console Alerts.

Usage:
  # Offline demo + write data.json for GitHub Pages:
  python3 nifty_spread_scanner.py --demo --json-out data.json

  # Live single run (ideal for GitHub Actions 5-min cron):
  python3 nifty_spread_scanner.py --json-out data.json

  # Live continuous 5-minute watch loop:
  python3 nifty_spread_scanner.py --watch --interval 300 --market-hours-only --json-out data.json
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import math
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

NIFTY_SYMBOL = "NSE:NIFTY50-INDEX"
NIFTY_LOT_SIZE = 65  # NSE Nifty 50 lot size (effective Jan 2026)
STRIKE_STEP = 50
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))

FYERS_VAGATOR_BASE = "https://api-t2.fyers.in/vagator/v2"
FYERS_API_V3_BASE = "https://api-t1.fyers.in/api/v3"


@dataclass(frozen=True)
class SpreadConfig:
    label: str
    expiry_flag: str  # "W" or "M"
    min_delta: float
    max_delta: float
    hedge_width: int
    min_credit_ratio: float
    profit_target_pct: float
    sd_floor_mult: float


WEEKLY_CFG = SpreadConfig(
    label="WEEKLY",
    expiry_flag="W",
    min_delta=0.14,
    max_delta=0.22,
    hedge_width=200,
    min_credit_ratio=0.18,
    profit_target_pct=0.65,
    sd_floor_mult=0.95,
)

MONTHLY_CFG = SpreadConfig(
    label="MONTHLY",
    expiry_flag="M",
    min_delta=0.18,
    max_delta=0.27,
    hedge_width=300,
    min_credit_ratio=0.22,
    profit_target_pct=0.55,
    sd_floor_mult=0.80,
)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("utf-8")


def load_cached_token(cache_path: Path) -> str | None:
    if not cache_path.exists():
        return None
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
        today_ist = dt.datetime.now(IST).strftime("%Y-%m-%d")
        if payload.get("date") == today_ist and payload.get("access_token"):
            return str(payload["access_token"])
    except (OSError, json.JSONDecodeError):
        return None
    return None


def save_cached_token(cache_path: Path, access_token: str) -> None:
    today_ist = dt.datetime.now(IST).strftime("%Y-%m-%d")
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(
        json.dumps({"date": today_ist, "access_token": access_token}, indent=2),
        encoding="utf-8",
    )
    try:
        os.chmod(cache_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def fyers_totp_login(
    fy_id: str,
    totp_key: str,
    pin: str,
    client_id: str,
    secret_key: str,
    redirect_uri: str,
    cache_path: Path,
    force_refresh: bool = False,
) -> str:
    if not force_refresh:
        cached = load_cached_token(cache_path)
        if cached:
            print(f"[AUTH] Reusing today's cached FYERS token from {cache_path}")
            return cached

    try:
        import pyotp
        import requests
        from fyers_apiv3 import fyersModel
    except ImportError as exc:
        raise RuntimeError(
            "Automated TOTP login requires: pip install fyers-apiv3 pyotp requests"
        ) from exc

    if "-" not in client_id:
        raise ValueError("FYERS_CLIENT_ID must be formatted like 'APPID-100'.")
    app_id_prefix, app_type = client_id.rsplit("-", 1)

    session = requests.Session()
    session.headers.update({"Content-Type": "application/json"})

    r1 = session.post(
        f"{FYERS_VAGATOR_BASE}/send_login_otp_v2",
        json={"fy_id": _b64(fy_id), "app_id": "2"},
        timeout=15,
    ).json()
    if r1.get("s") != "ok":
        raise RuntimeError(f"FYERS send_login_otp_v2 failed: {r1}")
    req_key = r1["request_key"]

    if (30 - (int(time.time()) % 30)) <= 2:
        time.sleep(3)
    otp_code = pyotp.TOTP(totp_key.replace(" ", "")).now()
    r2 = session.post(
        f"{FYERS_VAGATOR_BASE}/verify_otp",
        json={"request_key": req_key, "otp": otp_code},
        timeout=15,
    ).json()
    if r2.get("s") != "ok":
        raise RuntimeError(f"FYERS verify_otp failed: {r2}")
    req_key = r2["request_key"]

    r3 = session.post(
        f"{FYERS_VAGATOR_BASE}/verify_pin_v2",
        json={"request_key": req_key, "identity_type": "pin", "identifier": _b64(pin)},
        timeout=15,
    ).json()
    if r3.get("s") != "ok":
        raise RuntimeError(f"FYERS verify_pin_v2 failed: {r3}")
    bearer_token = r3["data"]["access_token"]

    r4 = session.post(
        f"{FYERS_API_V3_BASE}/token",
        headers={"Authorization": f"Bearer {bearer_token}"},
        json={
            "fyers_id": fy_id,
            "app_id": app_id_prefix,
            "redirect_uri": redirect_uri,
            "appType": app_type,
            "code_challenge": "",
            "state": "nifty_scanner",
            "scope": "",
            "nonce": "",
            "response_type": "code",
            "create_cookie": True,
        },
        timeout=15,
    ).json()
    redirect_url = r4.get("Url") or r4.get("url")
    if not redirect_url:
        raise RuntimeError(f"FYERS /api/v3/token failed to return redirect URL: {r4}")

    parsed_qs = urllib.parse.parse_qs(urllib.parse.urlparse(redirect_url).query)
    auth_codes = parsed_qs.get("auth_code")
    if not auth_codes:
        raise RuntimeError(f"auth_code missing in redirect URL: {redirect_url}")
    auth_code = auth_codes[0]

    fyers_session = fyersModel.SessionModel(
        client_id=client_id,
        secret_key=secret_key,
        redirect_uri=redirect_uri,
        response_type="code",
        grant_type="authorization_code",
    )
    fyers_session.set_token(auth_code)
    token_resp = fyers_session.generate_token()
    access_token = token_resp.get("access_token")
    if not access_token:
        raise RuntimeError(f"FYERS generate_token failed: {token_resp}")

    save_cached_token(cache_path, access_token)
    print(f"[AUTH] Fresh FYERS API v3 token generated and cached to {cache_path}")
    return str(access_token)


def send_telegram_alert(bot_token: str, chat_id: str, text: str) -> bool:
    if not bot_token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = json.dumps(
        {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True}
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except urllib.error.URLError as exc:
        print(f"[TELEGRAM WARN] Could not send alert: {exc}", file=sys.stderr)
        return False


def parse_chain(resp: dict[str, Any]) -> dict[str, Any]:
    data = resp.get("data", resp)
    calls: dict[int, dict[str, Any]] = {}
    puts: dict[int, dict[str, Any]] = {}
    spot = 0.0
    futures = 0.0

    for leg in data.get("optionsChain", []):
        opt_type = str(leg.get("option_type", "")).upper()
        strike = int(leg.get("strike_price", -1))
        if opt_type == "CE" and strike > 0:
            calls[strike] = leg
        elif opt_type == "PE" and strike > 0:
            puts[strike] = leg
        elif strike == -1 or opt_type == "":
            spot = float(leg.get("ltp", 0.0) or 0.0)
            futures = float(leg.get("fp", spot) or spot)

    vix_data = data.get("indiavixData") or {}
    call_oi = int(data.get("callOi", 0) or 0)
    put_oi = int(data.get("putOi", 0) or 0)
    pcr = (put_oi / call_oi) if call_oi > 0 else 0.0

    return {
        "spot": spot,
        "futures": futures,
        "india_vix": float(vix_data.get("ltp", 0.0) or 0.0),
        "call_oi": call_oi,
        "put_oi": put_oi,
        "pcr": pcr,
        "expiry_data": data.get("expiryData", []),
        "calls": calls,
        "puts": puts,
    }


def get_greek(leg: dict[str, Any], field: str, default: float = 0.0) -> float:
    greeks = leg.get("greeks") or {}
    val = greeks.get(field, leg.get(field, default))
    try:
        return float(val) if val is not None else default
    except (TypeError, ValueError):
        return default


def parse_expiry_date(date_str: str) -> dt.date:
    return dt.datetime.strptime(date_str, "%d-%m-%Y").date()


def compute_dte(expiry_date: dt.date, today: dt.date | None = None) -> float:
    ref = today or dt.datetime.now(IST).date()
    return max(0.5, float((expiry_date - ref).days))


def pick_expiries(
    expiry_data: list[dict[str, Any]],
    today: dt.date | None = None,
) -> dict[str, dict[str, Any]]:
    ref = today or dt.datetime.now(IST).date()
    parsed: list[tuple[dt.date, dict[str, Any]]] = []
    for item in expiry_data:
        try:
            parsed.append((parse_expiry_date(item["date"]), item))
        except (KeyError, ValueError):
            continue
    parsed.sort(key=lambda x: x[0])

    selected: dict[str, dict[str, Any]] = {}

    weeklies = [(d, e) for d, e in parsed if str(e.get("expiry_flag", "")).upper() == "W"]
    if not weeklies:
        weeklies = parsed[:3]
    usable_w = [(d, e) for d, e in weeklies if (d - ref).days >= 2]
    if usable_w:
        selected["W"] = usable_w[0][1]
    elif weeklies:
        selected["W"] = weeklies[0][1]

    monthlies = [(d, e) for d, e in parsed if str(e.get("expiry_flag", "")).upper() == "M"]
    if not monthlies and parsed:
        by_month: dict[tuple[int, int], tuple[dt.date, dict[str, Any]]] = {}
        for d, e in parsed:
            by_month[(d.year, d.month)] = (d, e)
        monthlies = sorted(by_month.values(), key=lambda x: x[0])
    usable_m = [(d, e) for d, e in monthlies if (d - ref).days >= 10]
    if usable_m:
        selected["M"] = usable_m[0][1]
    elif monthlies:
        selected["M"] = monthlies[0][1]

    return selected


def compute_expected_move(
    spot: float,
    calls: dict[int, dict[str, Any]],
    puts: dict[int, dict[str, Any]],
    dte: float,
    india_vix: float,
) -> dict[str, float]:
    common_strikes = sorted(set(calls.keys()) & set(puts.keys()))
    if not common_strikes:
        raise ValueError("No overlapping CE/PE strikes found in option chain.")

    atm = min(common_strikes, key=lambda s: abs(s - spot))
    atm_ce = calls[atm]
    atm_pe = puts[atm]

    straddle = float(atm_ce.get("ltp", 0.0) or 0.0) + float(atm_pe.get("ltp", 0.0) or 0.0)
    straddle_move = 0.85 * straddle

    ce_iv = get_greek(atm_ce, "iv", 0.0)
    pe_iv = get_greek(atm_pe, "iv", 0.0)
    valid_ivs = [x for x in (ce_iv, pe_iv) if x > 1.0]
    atm_iv = (sum(valid_ivs) / len(valid_ivs)) if valid_ivs else max(india_vix, 12.0)

    iv_1sd = spot * (atm_iv / 100.0) * math.sqrt(dte / 365.0)
    safe_move = max(iv_1sd, straddle_move)

    return {
        "atm": float(atm),
        "atm_iv": round(atm_iv, 2),
        "straddle": round(straddle, 2),
        "straddle_move": round(straddle_move, 1),
        "iv_1sd": round(iv_1sd, 1),
        "safe_move": round(safe_move, 1),
        "upper_1sd": round(spot + safe_move, 1),
        "lower_1sd": round(spot - safe_move, 1),
    }


def compute_max_pain(calls: dict[int, dict[str, Any]], puts: dict[int, dict[str, Any]]) -> int:
    strikes = sorted(set(calls.keys()) | set(puts.keys()))
    if not strikes:
        return 0

    def total_payout(expiry_px: int) -> float:
        ce_loss = sum(max(0, expiry_px - k) * int(leg.get("oi", 0) or 0) for k, leg in calls.items())
        pe_loss = sum(max(0, k - expiry_px) * int(leg.get("oi", 0) or 0) for k, leg in puts.items())
        return ce_loss + pe_loss

    return min(strikes, key=total_payout)


def find_oi_walls(
    legs: dict[int, dict[str, Any]],
    spot: float,
    side: str,
    top_n: int = 4,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    otm_legs = [
        leg
        for k, leg in legs.items()
        if (side == "CE" and k >= spot) or (side == "PE" and k <= spot)
    ]

    fresh_walls = sorted(
        [leg for leg in otm_legs if int(leg.get("oich", 0) or 0) > 0],
        key=lambda x: int(x.get("oich", 0) or 0),
        reverse=True,
    )[:top_n]

    near_heavy = sorted(
        [leg for leg in otm_legs if abs(int(leg["strike_price"]) - spot) <= 400],
        key=lambda x: int(x.get("oi", 0) or 0),
        reverse=True,
    )[:3]
    traps = [leg for leg in near_heavy if int(leg.get("oich", 0) or 0) < 0]

    return fresh_walls, traps


def estimate_delta_fallback(spot: float, strike: int, iv_1sd: float, side: str) -> float:
    if iv_1sd <= 1.0:
        return 0.5
    z = (strike - spot) / iv_1sd
    return (0.5 * math.erfc(z / math.sqrt(2.0))) if side == "CE" else (-0.5 * math.erfc(-z / math.sqrt(2.0)))


def suggest_credit_spread(
    legs: dict[int, dict[str, Any]],
    spot: float,
    em: dict[str, float],
    side: str,
    cfg: SpreadConfig,
) -> dict[str, Any] | None:
    min_dist = em["safe_move"] * cfg.sd_floor_mult
    candidates: list[tuple[float, dict[str, Any]]] = []

    for short_k, short_leg in sorted(legs.items()):
        dist = (short_k - spot) if side == "CE" else (spot - short_k)
        if dist < min_dist * 0.75:
            continue

        hedge_k = (short_k + cfg.hedge_width) if side == "CE" else (short_k - cfg.hedge_width)
        hedge_leg = legs.get(hedge_k)
        if not hedge_leg:
            continue

        short_ltp = float(short_leg.get("ltp", 0.0) or 0.0)
        hedge_ltp = float(hedge_leg.get("ltp", 0.0) or 0.0)
        net_credit = short_ltp - hedge_ltp
        if net_credit <= 2.0:
            continue

        raw_delta = get_greek(short_leg, "delta", 0.0)
        if abs(raw_delta) < 1e-4:
            raw_delta = estimate_delta_fallback(spot, short_k, em["iv_1sd"], side)
        abs_delta = abs(raw_delta)

        oich = int(short_leg.get("oich", 0) or 0)
        oi = int(short_leg.get("oi", 0) or 0)
        credit_ratio = net_credit / cfg.hedge_width

        target_delta = 0.5 * (cfg.min_delta + cfg.max_delta)
        delta_penalty = abs(abs_delta - target_delta) * 100.0
        outside_1sd_bonus = 20.0 if dist >= min_dist else -15.0
        oich_bonus = 25.0 if oich > 0 else -20.0
        ratio_bonus = 20.0 if credit_ratio >= cfg.min_credit_ratio else -10.0
        oi_rank_bonus = min(15.0, math.log10(max(oich, 1)) * 2.0)

        score = outside_1sd_bonus + oich_bonus + ratio_bonus + oi_rank_bonus - delta_penalty

        max_profit_rs = net_credit * NIFTY_LOT_SIZE
        max_loss_rs = (cfg.hedge_width - net_credit) * NIFTY_LOT_SIZE
        breakeven = (short_k + net_credit) if side == "CE" else (short_k - net_credit)
        pop_pct = max(5.0, min(97.0, (1.0 - abs_delta) * 100.0))

        candidates.append(
            (
                score,
                {
                    "strategy": "Bear Call Spread" if side == "CE" else "Bull Put Spread",
                    "side": side,
                    "short_strike": short_k,
                    "hedge_strike": hedge_k,
                    "hedge_width": cfg.hedge_width,
                    "short_symbol": short_leg.get("symbol", f"NIFTY {short_k} {side}"),
                    "hedge_symbol": hedge_leg.get("symbol", f"NIFTY {hedge_k} {side}"),
                    "short_ltp": round(short_ltp, 2),
                    "hedge_ltp": round(hedge_ltp, 2),
                    "net_credit": round(net_credit, 2),
                    "credit_ratio_pct": round(credit_ratio * 100.0, 1),
                    "meets_credit_rule": credit_ratio >= cfg.min_credit_ratio,
                    "abs_delta": round(abs_delta, 2),
                    "pop_pct": round(pop_pct, 1),
                    "breakeven": round(breakeven, 1),
                    "max_profit_rs": round(max_profit_rs, 0),
                    "max_loss_rs": round(max_loss_rs, 0),
                    "rr_ratio": round((max_loss_rs / max_profit_rs), 1) if max_profit_rs > 0 else 0.0,
                    "short_oi": oi,
                    "short_oich": oich,
                    "target_exit_spread": round(net_credit * (1.0 - cfg.profit_target_pct), 1),
                    "sl_exit_spread": round(net_credit * 2.0, 1),
                },
            )
        )

    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def serialize_wall(leg: dict[str, Any]) -> dict[str, Any]:
    return {
        "strike": int(leg["strike_price"]),
        "side": str(leg.get("option_type", "")).upper(),
        "symbol": str(leg.get("symbol", "")),
        "oi": int(leg.get("oi", 0) or 0),
        "oich": int(leg.get("oich", 0) or 0),
        "ltp": round(float(leg.get("ltp", 0.0) or 0.0), 2),
        "delta": round(abs(get_greek(leg, "delta", 0.0)), 2),
        "iv": round(get_greek(leg, "iv", 0.0), 1),
    }


def analyze_expiry(
    chain: dict[str, Any],
    expiry_date: dt.date,
    cfg: SpreadConfig,
    today: dt.date | None = None,
) -> dict[str, Any]:
    dte = compute_dte(expiry_date, today)
    spot = chain["spot"]
    em = compute_expected_move(spot, chain["calls"], chain["puts"], dte, chain["india_vix"])
    max_pain = compute_max_pain(chain["calls"], chain["puts"])
    ce_walls, ce_traps = find_oi_walls(chain["calls"], spot, "CE")
    pe_walls, pe_traps = find_oi_walls(chain["puts"], spot, "PE")
    bear_call = suggest_credit_spread(chain["calls"], spot, em, "CE", cfg)
    bull_put = suggest_credit_spread(chain["puts"], spot, em, "PE", cfg)

    return {
        "cfg": cfg,
        "expiry_date": expiry_date,
        "dte": dte,
        "chain": chain,
        "em": em,
        "max_pain": max_pain,
        "ce_walls": ce_walls,
        "ce_traps": ce_traps,
        "pe_walls": pe_walls,
        "pe_traps": pe_traps,
        "bear_call": bear_call,
        "bull_put": bull_put,
    }


def export_dashboard_json(reports: list[dict[str, Any]], out_path: Path, is_demo: bool) -> None:
    """Serialize all analyzed expiries into data.json for the GitHub Pages HTML dashboard."""
    now_ist = dt.datetime.now(IST)
    expiries_payload: dict[str, Any] = {}

    for r in reports:
        key = r["cfg"].label.lower()  # "weekly" or "monthly"
        c = r["chain"]
        expiries_payload[key] = {
            "label": r["cfg"].label,
            "expiry_date": r["expiry_date"].strftime("%a %d-%b-%Y"),
            "expiry_iso": r["expiry_date"].isoformat(),
            "dte": r["dte"],
            "lot_size": NIFTY_LOT_SIZE,
            "spot": round(c["spot"], 2),
            "futures": round(c["futures"], 2),
            "basis": round(c["futures"] - c["spot"], 2),
            "india_vix": round(c["india_vix"], 2),
            "pcr": round(c["pcr"], 2),
            "call_oi": c["call_oi"],
            "put_oi": c["put_oi"],
            "max_pain": r["max_pain"],
            "expected_move": r["em"],
            "ce_walls": [serialize_wall(x) for x in r["ce_walls"]],
            "pe_walls": [serialize_wall(x) for x in r["pe_walls"]],
            "ce_traps": [serialize_wall(x) for x in r["ce_traps"]],
            "pe_traps": [serialize_wall(x) for x in r["pe_traps"]],
            "spreads": {
                "bear_call": r["bear_call"],
                "bull_put": r["bull_put"],
            },
        }

    doc = {
        "mode": "DEMO" if is_demo else "LIVE",
        "updated_ist": now_ist.strftime("%d %b %Y, %H:%M IST"),
        "updated_iso": now_ist.isoformat(),
        "market_open": is_nse_market_open(now_ist),
        "lot_size": NIFTY_LOT_SIZE,
        "expiries": expiries_payload,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    print(f"[JSON] Dashboard snapshot written to {out_path}")


def format_lakhs(val: int) -> str:
    return f"{val / 100_000:+.2f}L" if val < 0 else f"{val / 100_000:.2f}L"


def print_expiry_report(report: dict[str, Any]) -> None:
    cfg: SpreadConfig = report["cfg"]
    chain = report["chain"]
    em = report["em"]
    expiry_date: dt.date = report["expiry_date"]

    sep = "=" * 78
    print(f"\n{sep}")
    print(f"NIFTY 50 {cfg.label} EXPIRY: {expiry_date.strftime('%a %d-%b-%Y')} | DTE: {report['dte']:.1f}d | Lot: {NIFTY_LOT_SIZE}")
    print(sep)
    print(
        f"Spot: {chain['spot']:,.2f} | Futures: {chain['futures']:,.2f} | India VIX: {chain['india_vix']:.2f} "
        f"| PCR: {chain['pcr']:.2f} | Max Pain: {report['max_pain']:,}"
    )
    print(
        f"1SD Expected Move: ±{em['safe_move']:.0f} pts  -->  "
        f"Range: {em['lower_1sd']:,.0f}  to  {em['upper_1sd']:,.0f}"
    )
    for spread in (report["bear_call"], report["bull_put"]):
        if not spread:
            continue
        status = "PASS" if spread["meets_credit_rule"] else "THIN"
        print(
            f"  [{spread['strategy']} | {status}] BUY {spread['hedge_symbol']} / SELL {spread['short_symbol']} "
            f"| Credit: {spread['net_credit']:.1f} pts (₹{spread['max_profit_rs']:,.0f}/lot)"
        )


def build_alert_signature(reports: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for r in reports:
        bc = r["bear_call"]
        bp = r["bull_put"]
        traps = [f"{int(x['strike_price'])}{x.get('option_type', '')}" for x in (r["ce_traps"] + r["pe_traps"])]
        parts.append(
            f"{r['cfg'].label}:BC={bc['short_strike'] if bc else 'NONE'}|"
            f"BP={bp['short_strike'] if bp else 'NONE'}|TRAPS={','.join(sorted(traps))}"
        )
    return ";".join(parts)


def build_telegram_summary(reports: list[dict[str, Any]]) -> str:
    now_str = dt.datetime.now(IST).strftime("%d-%b %H:%M IST")
    lines = [f"NIFTY 50 SPREAD SCAN ({now_str})"]
    for r in reports:
        c = r["chain"]
        em = r["em"]
        lines.append(
            f"\n[{r['cfg'].label} {r['expiry_date'].strftime('%d-%b')}] "
            f"Spot {c['spot']:,.0f} | VIX {c['india_vix']:.2f} | PCR {c['pcr']:.2f}"
        )
        lines.append(f"1SD: {em['lower_1sd']:,.0f} - {em['upper_1sd']:,.0f} (±{em['safe_move']:.0f})")
        for sp in (r["bear_call"], r["bull_put"]):
            if not sp:
                continue
            tag = "PASS" if sp["meets_credit_rule"] else "THIN"
            lines.append(
                f"- {sp['strategy']} [{tag}]: BUY {sp['hedge_strike']}{sp['side']} / "
                f"SELL {sp['short_strike']}{sp['side']} | Cr {sp['net_credit']:.1f} pts (₹{sp['max_profit_rs']:,.0f})"
            )
    return "\n".join(lines)


def fetch_live_option_chain(
    fyers: Any,
    symbol: str,
    strikecount: int = 30,
    timestamp: str = "",
) -> dict[str, Any]:
    payload = {"symbol": symbol, "strikecount": strikecount, "timestamp": timestamp, "greeks": "1"}
    resp = fyers.optionchain(data=payload)
    if not isinstance(resp, dict) or resp.get("code") != 200:
        raise RuntimeError(f"FYERS optionchain error: {resp}")
    return resp


def is_nse_market_open(now_ist: dt.datetime | None = None) -> bool:
    now = now_ist or dt.datetime.now(IST)
    if now.weekday() >= 5:
        return False
    return dt.time(9, 15) <= now.time() <= dt.time(15, 30)


def build_demo_response(
    spot: float,
    iv_pct: float,
    dte_days: int,
    expiry_date: dt.date,
    expiry_flag: str,
) -> dict[str, Any]:
    r = 0.065
    T = dte_days / 365.0
    sqrt_t = math.sqrt(T)

    def ncdf(x: float) -> float:
        return 0.5 * math.erfc(-x / math.sqrt(2.0))

    atm = round(spot / STRIKE_STEP) * STRIKE_STEP
    exp_str = expiry_date.strftime("%d-%m-%Y")
    exp_code = expiry_date.strftime("%y%b").upper()
    em_center = max(350.0, spot * (iv_pct / 100.0) * sqrt_t * 0.9)

    options_chain: list[dict[str, Any]] = [
        {
            "strike_price": -1,
            "option_type": "",
            "ltp": spot,
            "fp": round(spot + 42.0 * (dte_days / 7.0), 2),
            "symbol": NIFTY_SYMBOL,
        }
    ]

    for step in range(-28, 29):
        k = atm + step * STRIKE_STEP
        skew_iv = iv_pct + (0.35 if k < spot else -0.10) * (abs(k - spot) / 250.0)
        s_leg = max(0.08, skew_iv / 100.0)
        d1 = (math.log(spot / k) + (r + 0.5 * s_leg * s_leg) * T) / (s_leg * sqrt_t)
        d2 = d1 - s_leg * sqrt_t

        ce_px = max(1.0, spot * ncdf(d1) - k * math.exp(-r * T) * ncdf(d2))
        pe_px = max(1.0, k * math.exp(-r * T) * ncdf(-d2) - spot * ncdf(-d1))
        ce_delta = ncdf(d1)
        pe_delta = ce_delta - 1.0

        round_boost = 2.4 if k % 500 == 0 else (1.5 if k % 100 == 0 else 0.7)
        sigma_oi = max(260.0, em_center * 0.6)
        ce_oi = int(1_800_000 * round_boost * math.exp(-((k - (spot + em_center)) ** 2) / (2 * sigma_oi**2)))
        pe_oi = int(2_100_000 * round_boost * math.exp(-((k - (spot - em_center)) ** 2) / (2 * sigma_oi**2)))
        ce_oich = int(ce_oi * (0.28 if k >= spot + 250 else -0.06))
        pe_oich = int(pe_oi * (0.31 if k <= spot - 250 else 0.04))

        options_chain.append(
            {
                "strike_price": k,
                "option_type": "CE",
                "ltp": round(ce_px, 2),
                "oi": max(50_000, ce_oi),
                "oich": ce_oich,
                "symbol": f"NSE:NIFTY{exp_code}{k}CE",
                "greeks": {"delta": round(ce_delta, 4), "iv": round(skew_iv, 2)},
            }
        )
        options_chain.append(
            {
                "strike_price": k,
                "option_type": "PE",
                "ltp": round(pe_px, 2),
                "oi": max(50_000, pe_oi),
                "oich": pe_oich,
                "symbol": f"NSE:NIFTY{exp_code}{k}PE",
                "greeks": {"delta": round(pe_delta, 4), "iv": round(skew_iv, 2)},
            }
        )

    return {
        "code": 200,
        "s": "ok",
        "data": {
            "callOi": sum(x["oi"] for x in options_chain if x["option_type"] == "CE"),
            "putOi": sum(x["oi"] for x in options_chain if x["option_type"] == "PE"),
            "indiavixData": {"ltp": iv_pct},
            "expiryData": [
                {
                    "date": exp_str,
                    "expiry": str(int(dt.datetime.combine(expiry_date, dt.time(15, 30)).timestamp())),
                    "expiry_flag": expiry_flag,
                }
            ],
            "optionsChain": options_chain,
        },
    }


def run_scan_cycle(
    args: argparse.Namespace,
    weekly_cfg: SpreadConfig,
    monthly_cfg: SpreadConfig,
    fyers: Any | None,
    cycle_num: int,
) -> list[dict[str, Any]]:
    now_ist = dt.datetime.now(IST)
    print(f"\n[SCAN #{cycle_num} | {now_ist.strftime('%Y-%m-%d %H:%M:%S IST')}]")

    if args.demo:
        today = now_ist.date()
        days_to_tue = (1 - today.weekday()) % 7
        weekly_exp = today + dt.timedelta(days=days_to_tue if days_to_tue >= 2 else days_to_tue + 7)
        monthly_exp = weekly_exp + dt.timedelta(days=21)
        drift = (cycle_num - 1) * 35.0
        w_resp = build_demo_response(25450.0 + drift, 13.5, (weekly_exp - today).days, weekly_exp, "W")
        m_resp = build_demo_response(25450.0 + drift, 14.2, (monthly_exp - today).days, monthly_exp, "M")
        return [
            analyze_expiry(parse_chain(w_resp), weekly_exp, weekly_cfg, today),
            analyze_expiry(parse_chain(m_resp), monthly_exp, monthly_cfg, today),
        ]

    base_resp = fetch_live_option_chain(fyers, NIFTY_SYMBOL, strikecount=args.strikecount, timestamp="")
    base_chain = parse_chain(base_resp)
    expiries = pick_expiries(base_chain["expiry_data"])
    if not expiries:
        raise RuntimeError("No active expiries returned in FYERS expiryData.")

    reports: list[dict[str, Any]] = []
    for flag, cfg in (("W", weekly_cfg), ("M", monthly_cfg)):
        exp_item = expiries.get(flag)
        if not exp_item:
            continue
        exp_date = parse_expiry_date(exp_item["date"])
        resp = fetch_live_option_chain(
            fyers,
            NIFTY_SYMBOL,
            strikecount=args.strikecount,
            timestamp=str(exp_item["expiry"]),
        )
        reports.append(analyze_expiry(parse_chain(resp), exp_date, cfg))
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Nifty 50 1SD Expected Move, Delta-OI Wall & Hedged Credit Spread Scanner (FYERS API v3)"
    )
    parser.add_argument("--client-id", default=os.getenv("FYERS_CLIENT_ID", ""), help="FYERS App Client ID")
    parser.add_argument("--access-token", default=os.getenv("FYERS_ACCESS_TOKEN", ""), help="Direct FYERS Access Token")
    parser.add_argument("--fy-id", default=os.getenv("FYERS_USER_ID", ""), help="FYERS User ID for TOTP login")
    parser.add_argument("--totp-key", default=os.getenv("FYERS_TOTP_KEY", ""), help="FYERS Base32 TOTP secret key")
    parser.add_argument("--pin", default=os.getenv("FYERS_PIN", ""), help="FYERS 4-digit PIN")
    parser.add_argument("--secret-key", default=os.getenv("FYERS_SECRET_KEY", ""), help="FYERS App Secret Key")
    parser.add_argument(
        "--redirect-uri",
        default=os.getenv("FYERS_REDIRECT_URI", "https://trade.fyers.in/api-login/redirect-uri/index.html"),
        help="FYERS App Redirect URI",
    )
    parser.add_argument("--token-cache", default="fyers_token_cache.json", help="Daily token cache path")
    parser.add_argument("--force-login", action="store_true", help="Ignore cached token and re-run TOTP login")
    parser.add_argument("--strikecount", type=int, default=30, help="Strikes each side of ATM (max 50)")
    parser.add_argument("--weekly-width", type=int, default=200, help="Weekly hedge width in pts")
    parser.add_argument("--monthly-width", type=int, default=300, help="Monthly hedge width in pts")
    parser.add_argument("--json-out", default="", help="Write dashboard snapshot JSON to this path (e.g. data.json)")
    parser.add_argument("--watch", action="store_true", help="Run continuously on an interval")
    parser.add_argument("--interval", type=int, default=300, help="Refresh interval in seconds (default: 300)")
    parser.add_argument("--max-cycles", type=int, default=0, help="Stop after N cycles (0 = indefinite)")
    parser.add_argument("--market-hours-only", action="store_true", help="Only scan during NSE hours (09:15-15:30 IST)")
    parser.add_argument("--tg-token", default=os.getenv("TELEGRAM_BOT_TOKEN", ""), help="Telegram Bot Token")
    parser.add_argument("--tg-chat-id", default=os.getenv("TELEGRAM_CHAT_ID", ""), help="Telegram Chat ID")
    parser.add_argument("--always-notify", action="store_true", help="Send Telegram update every cycle")
    parser.add_argument("--demo", action="store_true", help="Run offline with synthetic FYERS v3 payloads")
    args = parser.parse_args()

    weekly_cfg = SpreadConfig(**{**WEEKLY_CFG.__dict__, "hedge_width": args.weekly_width})
    monthly_cfg = SpreadConfig(**{**MONTHLY_CFG.__dict__, "hedge_width": args.monthly_width})

    fyers = None
    if not args.demo:
        if not args.client_id:
            print("Error: Provide --client-id (or FYERS_CLIENT_ID), or run with --demo.", file=sys.stderr)
            return 1

        access_token = args.access_token
        if not access_token:
            missing = [
                name
                for name, val in (
                    ("FYERS_USER_ID", args.fy_id),
                    ("FYERS_TOTP_KEY", args.totp_key),
                    ("FYERS_PIN", args.pin),
                    ("FYERS_SECRET_KEY", args.secret_key),
                )
                if not val
            ]
            if missing:
                print(
                    f"Error: Provide FYERS_ACCESS_TOKEN or set {', '.join(missing)} for automated TOTP login.",
                    file=sys.stderr,
                )
                return 1
            access_token = fyers_totp_login(
                fy_id=args.fy_id,
                totp_key=args.totp_key,
                pin=args.pin,
                client_id=args.client_id,
                secret_key=args.secret_key,
                redirect_uri=args.redirect_uri,
                cache_path=Path(args.token_cache),
                force_refresh=args.force_login,
            )

        try:
            from fyers_apiv3 import fyersModel
        except ImportError:
            print("Error: fyers-apiv3 is not installed. Run: pip install fyers-apiv3", file=sys.stderr)
            return 1

        fyers = fyersModel.FyersModel(
            client_id=args.client_id,
            is_async=False,
            token=access_token,
            log_path="",
        )

    last_sig = ""
    cycle = 0
    try:
        while True:
            if args.market_hours_only and not args.demo and not is_nse_market_open():
                if not args.watch:
                    print("[IDLE] Outside NSE hours (09:15-15:30 IST). Skipping scan.")
                    break
                print(f"[IDLE] Outside NSE hours ({dt.datetime.now(IST).strftime('%H:%M IST')}). Sleeping {args.interval}s...")
                time.sleep(max(10, args.interval))
                continue

            cycle += 1
            try:
                reports = run_scan_cycle(args, weekly_cfg, monthly_cfg, fyers, cycle)
                for r in reports:
                    print_expiry_report(r)
                if args.json_out:
                    export_dashboard_json(reports, Path(args.json_out), is_demo=args.demo)

                sig = build_alert_signature(reports)
                changed = sig != last_sig
                if (changed or args.always_notify) and args.tg_token and args.tg_chat_id:
                    sent = send_telegram_alert(args.tg_token, args.tg_chat_id, build_telegram_summary(reports))
                    print(f"[ALERT] Telegram {'sent' if sent else 'failed'}.")
                last_sig = sig
            except Exception as exc:
                print(f"[SCAN ERROR] Cycle #{cycle}: {exc}", file=sys.stderr)
                if not args.watch:
                    return 1

            if not args.watch or (args.max_cycles > 0 and cycle >= args.max_cycles):
                break
            time.sleep(max(1, args.interval))
    except KeyboardInterrupt:
        print("\nScanner stopped by user.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
