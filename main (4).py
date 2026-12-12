"""HYDRA Mining API.

Backend responsibilities are deliberately limited to:
- Telegram identity authentication
- TON wallet proof verification
- TON rig-payment intents and blockchain verification
- Withdrawal request records and admin review
- Contest submission records and admin review

IMPORTANT: This service does not store, calculate, synchronize, or validate HYDRA
user balances, mining accrual, rig ownership, check-ins, spins, or task rewards.
Those remain in Telegram CloudStorage as requested by the project owner.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import parse_qsl, urlsplit
from typing import Optional, Literal

import httpx
from fastapi import FastAPI, Header, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl
from supabase import create_client, Client, ClientOptions

APP_NAME = "HYDRA Mining API"
SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
ADMIN_BOT_TOKEN = os.getenv("ADMIN_BOT_TOKEN", "")
ADMIN_TELEGRAM_IDS = {x.strip() for x in os.getenv("ADMIN_TELEGRAM_IDS", "").split(",") if x.strip()}
TONCENTER_API_KEY = os.getenv("TONCENTER_API_KEY", "")
TONCENTER_BASE = os.getenv("TONCENTER_BASE", "https://toncenter.com/api/v2").rstrip("/")
PAYMENT_WALLET = os.getenv("PAYMENT_WALLET", "")
TONCONNECT_DOMAIN = os.getenv("TONCONNECT_DOMAIN", "").strip().lower()
FRONTEND_ORIGINS = [x.strip() for x in os.getenv("FRONTEND_ORIGINS", "").split(",") if x.strip()]
TON_MAINNET = "-239"

_db: Optional[Client] = None
_supabase_http: Optional[httpx.Client] = None

if SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY:
    # Use HTTP/1.1 for Supabase requests to avoid the HTTP/2 connection-state
    # errors observed in the deployment logs.
    _supabase_http = httpx.Client(
        http2=False,
        timeout=20.0,
        limits=httpx.Limits(
            max_connections=20,
            max_keepalive_connections=5,
        ),
    )
    _db = create_client(
        SUPABASE_URL,
        SUPABASE_SERVICE_ROLE_KEY,
        options=ClientOptions(httpx_client=_supabase_http),
    )

app = FastAPI(title=APP_NAME, version="2.0.0")
_admin_poll_task: Optional[asyncio.Task] = None
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


def database() -> Client:
    if _db is None:
        raise HTTPException(503, "Supabase is not configured")
    return _db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_decimal(value) -> Decimal:
    try:
        return Decimal(str(value))
    except (InvalidOperation, TypeError):
        raise HTTPException(400, "Invalid numeric value")


def telegram_user(init_data: str) -> dict:
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(503, "Telegram bot token is not configured")
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash")
        auth_date = int(pairs.get("auth_date", "0"))
    except Exception:
        raise HTTPException(401, "Invalid Telegram initData")
    if abs(int(time.time()) - auth_date) > 86400:
        raise HTTPException(401, "Telegram initData expired")
    check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret = hmac.new(b"WebAppData", TELEGRAM_BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated = hmac.new(secret, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated, received_hash):
        raise HTTPException(401, "Telegram initData signature mismatch")
    try:
        user = json.loads(pairs["user"])
        if not user.get("id"):
            raise ValueError()
        return user
    except Exception:
        raise HTTPException(401, "Telegram user information is missing")


def current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("tma "):
        raise HTTPException(401, "Missing Telegram Mini App authorization")
    tg = telegram_user(authorization[4:])
    rows = database().table("app_users").select("telegram_id,username,first_name,last_name,created_at").eq("telegram_id", int(tg["id"])).limit(1).execute().data
    if not rows:
        raise HTTPException(401, "Authenticate with /auth/telegram first")
    return {**rows[0], "is_admin": str(tg["id"]) in ADMIN_TELEGRAM_IDS}


def admin_user(user=Depends(current_user)) -> dict:
    if not user.get("is_admin"):
        raise HTTPException(403, "Admin access required")
    return user


def normalize_ton_address(value: Optional[str]) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    address = value.strip()
    if ":" in address:
        try:
            wc, account = address.split(":", 1)
            wc_i = int(wc)
            account = account.lower()
            if -128 <= wc_i <= 127 and len(account) == 64 and all(c in "0123456789abcdef" for c in account):
                return f"{wc_i}:{account}"
        except Exception:
            return None
        return None
    try:
        encoded = address.replace("-", "+").replace("_", "/")
        encoded += "=" * ((4 - len(encoded) % 4) % 4)
        decoded = base64.b64decode(encoded, validate=True)
        if len(decoded) != 36 or (decoded[0] & 0x7F) not in (0x11, 0x51):
            return None
        data, checksum = decoded[:-2], decoded[-2:]
        crc = 0
        for byte in data:
            crc ^= byte << 8
            for _ in range(8):
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        if checksum != crc.to_bytes(2, "big"):
            return None
        wc = int.from_bytes(decoded[1:2], "big", signed=True)
        return f"{wc}:{decoded[2:34].hex()}"
    except Exception:
        return None


def toncenter_headers() -> dict:
    return {"X-API-Key": TONCENTER_API_KEY} if TONCENTER_API_KEY else {}


def toncenter_json(response: httpx.Response) -> dict:
    if response.status_code != 200:
        raise HTTPException(502, "TON Center request failed")
    try:
        data = response.json()
    except Exception:
        raise HTTPException(502, "TON Center returned invalid data")
    if data.get("ok") is False:
        raise HTTPException(502, "TON Center rejected the request")
    return data


def ton_wallet_public_key(address: str) -> str:
    if not TONCENTER_API_KEY:
        raise HTTPException(503, "TONCENTER_API_KEY is not configured")
    try:
        with httpx.Client(timeout=15) as client:
            info = toncenter_json(client.get(f"{TONCENTER_BASE}/getWalletInformation", params={"address": address}, headers=toncenter_headers())).get("result") or {}
            if info.get("wallet") is not True or info.get("account_state") != "active":
                raise ValueError("Wallet is not active")
            wallet_type = str(info.get("wallet_type") or "").lower()
            if not any(v in wallet_type for v in ("wallet v1", "wallet v2", "wallet v3", "wallet v4", "wallet v5", "wallet highload")):
                raise ValueError("Unsupported wallet type")
            result = toncenter_json(client.post(f"{TONCENTER_BASE}/runGetMethod", json={"address": address, "method": "get_public_key", "stack": []}, headers={**toncenter_headers(), "Content-Type": "application/json"})).get("result") or {}
            stack = result.get("stack") or []
            if not stack:
                raise ValueError("Public key missing")
            item = stack[0]
            raw = item[1] if isinstance(item, (list, tuple)) and len(item) > 1 else item.get("value")
            number = int(str(raw), 0) if str(raw).lower().startswith("0x") else int(str(raw))
            return f"{number:064x}"[-64:]
    except HTTPException:
        raise
    except Exception as exc:
        print(f"TON wallet key lookup failed: {exc}")
        raise HTTPException(401, "Could not validate the connected TON wallet")


async def find_matching_transfer(destination: str, amount_nano: int, memo: str, expected_sender: str):
    if not TONCENTER_API_KEY:
        raise HTTPException(503, "TONCENTER_API_KEY is not configured")
    dest_norm, sender_norm = normalize_ton_address(destination), normalize_ton_address(expected_sender)
    if not dest_norm or not sender_norm:
        raise HTTPException(503, "Payment or connected wallet address is invalid")
    async with httpx.AsyncClient(timeout=25) as client:
        response = await client.get(f"{TONCENTER_BASE}/getTransactions", params={"address": destination, "limit": 100}, headers=toncenter_headers())
    payload = toncenter_json(response)
    for tx in payload.get("result", []):
        inbound = tx.get("in_msg") or {}
        description = tx.get("description") or {}
        if inbound.get("bounced") is True or description.get("aborted") is True:
            continue
        if (normalize_ton_address(inbound.get("destination")) == dest_norm
            and normalize_ton_address(inbound.get("source")) == sender_norm
            and int(inbound.get("value") or 0) == amount_nano
            and str(inbound.get("message") or "").strip() == memo):
            txid = tx.get("transaction_id") or {}
            tx_hash = txid.get("hash") or tx.get("hash")
            if tx_hash:
                return {"transaction_hash": tx_hash, "timestamp": int(tx.get("utime") or 0), "raw": tx}
    return None


class AuthBody(BaseModel):
    init_data: str

class WalletProofBody(BaseModel):
    address: str = Field(min_length=20, max_length=128)
    network: str
    public_key: Optional[str] = None
    wallet_state_init: str = Field(min_length=20)
    proof: dict

class BuyBody(BaseModel):
    rig_id: int
    quantity: int = Field(default=1, ge=1, le=20)

class VerifyBody(BaseModel):
    payment_intent_id: str

class ContestBody(BaseModel):
    post_url: HttpUrl
    contest_type: Literal["regular", "special"] = "regular"

class WithdrawBody(BaseModel):
    amount: Decimal = Field(gt=0)

class ReviewBody(BaseModel):
    approved: bool
    note: Optional[str] = Field(default=None, max_length=1000)


@app.get("/")
def root():
    return {"ok": True, "service": APP_NAME, "version": "2.0.0"}

@app.get("/health")
def health():
    return {"ok": True, "database_configured": _db is not None, "telegram_configured": bool(TELEGRAM_BOT_TOKEN), "toncenter_configured": bool(TONCENTER_API_KEY), "payment_wallet_configured": bool(PAYMENT_WALLET), "admin_bot_configured": bool(ADMIN_BOT_TOKEN)}

@app.post("/auth/telegram")
def authenticate(body: AuthBody):
    tg = telegram_user(body.init_data)
    row = {
        "telegram_id": int(tg["id"]), "username": tg.get("username"),
        "first_name": tg.get("first_name"), "last_name": tg.get("last_name")
    }
    saved = database().table("app_users").upsert(row, on_conflict="telegram_id").execute().data
    return {"ok": True, "user": saved[0] if saved else row, "is_admin": str(tg["id"]) in ADMIN_TELEGRAM_IDS}

@app.get("/rigs")
def list_rigs():
    rows = database().table("rig_catalogue").select("id,name,price_ton,mining_rate,is_active,display_order").eq("is_active", True).order("display_order").execute().data or []
    return {"rigs": rows}

@app.get("/wallet")
def get_wallet(user=Depends(current_user)):
    rows = database().table("wallets").select("wallet_address,verified_at").eq("telegram_id", user["telegram_id"]).limit(1).execute().data or []
    return {"wallet": rows[0] if rows else None}

@app.post("/wallet/proof-payload")
def wallet_proof_payload(user=Depends(current_user)):
    payload = secrets.token_urlsafe(32)
    expires = utcnow() + timedelta(minutes=5)
    database().table("wallet_proof_challenges").insert({"telegram_id": user["telegram_id"], "payload": payload, "expires_at": expires.isoformat()}).execute()
    return {"payload": payload, "expires_at": expires.isoformat(), "domain": TONCONNECT_DOMAIN}

@app.post("/wallet/verify-proof")
def verify_wallet(body: WalletProofBody, user=Depends(current_user)):
    if body.network != TON_MAINNET:
        raise HTTPException(400, "Connect a TON mainnet wallet")
    normalized = normalize_ton_address(body.address)
    if not normalized:
        raise HTTPException(400, "Invalid TON wallet address")
    proof = body.proof or {}
    domain = (proof.get("domain") or {}).get("value", "")
    domain_len = (proof.get("domain") or {}).get("lengthBytes")
    payload = proof.get("payload", "")
    timestamp = int(proof.get("timestamp", 0))
    if not TONCONNECT_DOMAIN or domain != TONCONNECT_DOMAIN or domain_len != len(domain.encode()):
        raise HTTPException(401, "TON proof domain mismatch")
    if abs(int(time.time()) - timestamp) > 600:
        raise HTTPException(401, "TON proof expired")
    challenges = database().table("wallet_proof_challenges").select("id,payload,expires_at,used_at").eq("telegram_id", user["telegram_id"]).eq("payload", payload).is_("used_at", "null").limit(1).execute().data or []
    if not challenges:
        raise HTTPException(401, "Wallet proof challenge invalid or already used")
    challenge = challenges[0]
    if datetime.fromisoformat(challenge["expires_at"].replace("Z", "+00:00")) < utcnow():
        raise HTTPException(401, "Wallet proof challenge expired")
    try:
        from tonsdk.boc import Cell
        from nacl.signing import VerifyKey
        state_cell = Cell.one_from_boc(base64.b64decode(body.wallet_state_init))
        wc, account_hash = normalized.split(":", 1)
        if state_cell.bytes_hash().hex().lower() != account_hash.lower():
            raise ValueError("State init does not derive to address")
        chain_key = ton_wallet_public_key(body.address)
        if body.public_key and body.public_key.lower().removeprefix("0x") != chain_key:
            raise ValueError("Public key mismatch")
        message = (b"ton-proof-item-v2/" + struct.pack(">i", int(wc)) + bytes.fromhex(account_hash)
                   + struct.pack("<I", domain_len) + domain.encode() + struct.pack("<Q", timestamp) + payload.encode())
        digest = hashlib.sha256(b"\xff\xffton-connect" + hashlib.sha256(message).digest()).digest()
        VerifyKey(bytes.fromhex(chain_key)).verify(digest, base64.b64decode(proof.get("signature", "")))
    except HTTPException:
        raise
    except Exception as exc:
        print(f"Wallet proof failed for Telegram user {user['telegram_id']}: {exc}")
        raise HTTPException(401, "TON wallet ownership proof could not be verified")
    consumed = database().table("wallet_proof_challenges").update({"used_at": utcnow().isoformat()}).eq("id", challenge["id"]).is_("used_at", "null").execute().data or []
    if not consumed:
        raise HTTPException(409, "Wallet proof challenge was already used")
    database().table("wallets").upsert({"telegram_id": user["telegram_id"], "wallet_address": normalized, "verified_at": utcnow().isoformat()}, on_conflict="telegram_id").execute()
    return {"verified": True, "wallet_address": normalized}

@app.post("/payments/rig-intent")
def create_payment_intent(body: BuyBody, user=Depends(current_user)):
    if not PAYMENT_WALLET or not normalize_ton_address(PAYMENT_WALLET):
        raise HTTPException(503, "PAYMENT_WALLET is missing or invalid")
    wallet_rows = database().table("wallets").select("wallet_address").eq("telegram_id", user["telegram_id"]).limit(1).execute().data or []
    if not wallet_rows:
        raise HTTPException(400, "Verify your TON wallet first")
    rigs = database().table("rig_catalogue").select("id,name,price_ton,mining_rate").eq("id", body.rig_id).eq("is_active", True).limit(1).execute().data or []
    if not rigs:
        raise HTTPException(404, "Rig not found or unavailable")
    rig = rigs[0]
    amount_ton = as_decimal(rig["price_ton"]) * body.quantity
    amount_nano = int(amount_ton * Decimal(1_000_000_000))
    if amount_nano <= 0:
        raise HTTPException(400, "Rig price is not configured")
    intent_id = str(uuid.uuid4())
    memo = f"HYDRA:{intent_id}"
    expires = utcnow() + timedelta(minutes=20)
    row = database().table("payment_intents").insert({
        "id": intent_id, "telegram_id": user["telegram_id"], "rig_id": rig["id"],
        "rig_name": rig["name"], "rig_mining_rate": str(rig["mining_rate"]),
        "quantity": body.quantity, "price_ton": str(amount_ton),
        "amount_nano": amount_nano, "sender_wallet": wallet_rows[0]["wallet_address"],
        "destination_wallet": PAYMENT_WALLET, "memo": memo, "status": "pending",
        "expires_at": expires.isoformat()
    }).execute().data[0]
    return {"payment": row, "memo": memo, "destination_wallet": PAYMENT_WALLET, "amount_ton": str(amount_ton), "amount_nano": amount_nano}

@app.post("/payments/verify")
async def verify_payment(body: VerifyBody, user=Depends(current_user)):
    rows = database().table("payment_intents").select("*").eq("id", body.payment_intent_id).eq("telegram_id", user["telegram_id"]).limit(1).execute().data or []
    if not rows:
        raise HTTPException(404, "Payment request not found")
    intent = rows[0]
    if intent["status"] == "verified":
        return {"status": "verified", "payment": intent}
    event = await find_matching_transfer(intent["destination_wallet"], int(intent["amount_nano"]), intent["memo"], intent["sender_wallet"])
    expires = datetime.fromisoformat(intent["expires_at"].replace("Z", "+00:00"))
    if not event:
        if expires < utcnow():
            database().table("payment_intents").update({"status": "expired"}).eq("id", intent["id"]).eq("status", "pending").execute()
            raise HTTPException(400, "Payment request expired; no matching transaction was found")
        return {"status": "pending", "message": "TON transaction has not appeared yet"}
    # Accept only transactions that occurred within this payment intent's
    # creation-to-expiry window. Fail closed if either timestamp is invalid.
    try:
        created = datetime.fromisoformat(intent["created_at"].replace("Z", "+00:00"))
        transaction_time = datetime.fromtimestamp(int(event["timestamp"]), timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        raise HTTPException(400, "Payment or transaction timestamp is invalid")

    if transaction_time < created or transaction_time > expires:
        raise HTTPException(400, "Transaction timestamp is outside the payment window")
    try:
        updated = database().table("payment_intents").update({
            "status": "verified", "transaction_hash": event["transaction_hash"],
            "verified_at": utcnow().isoformat(), "blockchain_data": event["raw"]
        }).eq("id", intent["id"]).eq("status", "pending").execute().data
    except Exception as exc:
        print(f"Could not save verified payment: {exc}")
        raise HTTPException(409, "This blockchain transaction may already have been used")
    if not updated:
        latest = database().table("payment_intents").select("*").eq("id", intent["id"]).limit(1).execute().data or []
        if not latest or latest[0].get("status") != "verified":
            raise HTTPException(409, "Payment verification is already being processed; retry shortly")
        final = latest[0]
    else:
        final = updated[0]
    return {"status": "verified", "payment": final, "rig": {"id": intent["rig_id"], "name": intent["rig_name"], "quantity": intent["quantity"]}}

@app.get("/payments/confirmed")
def confirmed_payments(user=Depends(current_user)):
    rows = database().table("payment_intents").select("id,rig_id,rig_name,rig_mining_rate,quantity,price_ton,verified_at,transaction_hash").eq("telegram_id", user["telegram_id"]).eq("status", "verified").is_("cloud_applied_at", "null").order("verified_at").execute().data or []
    return {"payments": rows}

@app.post("/payments/{payment_id}/ack")
def acknowledge_payment(payment_id: str, user=Depends(current_user)):
    rows = database().table("payment_intents").update({"cloud_applied_at": utcnow().isoformat()}).eq("id", payment_id).eq("telegram_id", user["telegram_id"]).eq("status", "verified").is_("cloud_applied_at", "null").execute().data or []
    return {"ok": True, "acknowledged": bool(rows)}

@app.post("/contest/submit")
def submit_contest(body: ContestBody, user=Depends(current_user)):
    wallet = database().table("wallets").select("wallet_address").eq("telegram_id", user["telegram_id"]).limit(1).execute().data or []
    if not wallet:
        raise HTTPException(400, "Verify your TON wallet before submitting")

    contest_type = body.contest_type
    post_url = str(body.post_url)
    if contest_type == "special":
        parsed = urlsplit(post_url)
        path_parts = [part for part in parsed.path.split("/") if part]
        if (parsed.scheme != "https" or (parsed.hostname or "").lower() != "t.me"
                or len(path_parts) != 2 or path_parts[0].lower() != "promoter0007"
                or not path_parts[1].isdigit()):
            raise HTTPException(400, "Special task requires a Telegram post link from t.me/Promoter0007/<post_id>")
        reward = "7"
        cooldown_start = (utcnow() - timedelta(hours=24)).isoformat()
        recent = (database().table("contest_submissions").select("created_at")
                  .eq("telegram_id", user["telegram_id"]).eq("contest_type", "special")
                  .gte("created_at", cooldown_start).order("created_at", desc=True).limit(1).execute().data or [])
        if recent:
            raise HTTPException(409, "You can submit another Special post after 24 hours from your last submission")
    else:
        reward_rows = database().table("system_settings").select("value").eq("key", "contest_reward").limit(1).execute().data or []
        reward = str((reward_rows[0]["value"] if reward_rows else 12.5))
        today = utcnow().date().isoformat()
        existing = (database().table("contest_submissions").select("id")
                    .eq("telegram_id", user["telegram_id"]).eq("contest_type", "regular")
                    .eq("submission_date", today).limit(1).execute().data or [])
        if existing:
            raise HTTPException(409, "You have already submitted a regular contest post today")

    today = utcnow().date().isoformat()
    try:
        row = database().table("contest_submissions").insert({
            "telegram_id": user["telegram_id"], "post_url": post_url,
            "contest_type": contest_type, "submission_date": today,
            "reward_amount": reward, "status": "pending"
        }).execute().data[0]
    except Exception as exc:
        print(f"Contest submission insert failed: {exc}")
        raise HTTPException(409, "Submission could not be saved. Please try again.")
    notify_admins("contest", row)
    return {"submission": row, "message": "Contest submission sent for admin review"}

@app.get("/contest/mine")
def my_contest_submissions(user=Depends(current_user)):
    rows = database().table("contest_submissions").select("id,post_url,contest_type,submission_date,reward_amount,status,admin_note,created_at,reviewed_at").eq("telegram_id", user["telegram_id"]).order("created_at", desc=True).execute().data or []
    return {"submissions": rows}

@app.post("/withdrawals")
def create_withdrawal(body: WithdrawBody, user=Depends(current_user)):
    """Create an operational request only. No balance is read, stored, reserved or checked."""
    amount = as_decimal(body.amount)
    if amount < Decimal("100"):
        raise HTTPException(400, "Minimum withdrawal is 100 HYDRA")

    # A premium rig must have at least one successfully verified TON purchase.
    # Free Miner is assigned by /auth/telegram and never creates a paid intent.
    premium_rigs = (
        database()
        .table("payment_intents")
        .select("id")
        .eq("telegram_id", user["telegram_id"])
        .eq("status", "verified")
        .gt("amount_nano", 0)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not premium_rigs:
        raise HTTPException(
            403,
            "Unlock at least one premium rig before requesting a withdrawal. Free Miner does not count."
        )

    wallet = database().table("wallets").select("wallet_address").eq("telegram_id", user["telegram_id"]).limit(1).execute().data or []
    if not wallet:
        raise HTTPException(400, "Verify your TON wallet before requesting withdrawal")
    row = database().table("withdrawals").insert({
        "telegram_id": user["telegram_id"], "wallet_address": wallet[0]["wallet_address"],
        "amount": str(amount), "fee": "0", "payout_amount": str(amount), "status": "pending"
    }).execute().data[0]
    notify_admins("withdrawal", row)
    return {"withdrawal": row, "message": "Withdrawal request submitted"}

@app.get("/withdrawals")
def my_withdrawals(user=Depends(current_user)):
    rows = database().table("withdrawals").select("id,amount,fee,payout_amount,wallet_address,status,admin_note,created_at,reviewed_at,paid_at,payout_transaction_hash").eq("telegram_id", user["telegram_id"]).order("created_at", desc=True).execute().data or []
    return {"withdrawals": rows}

@app.get("/history")
def history(user=Depends(current_user)):
    client = database()
    payments = client.table("payment_intents").select("id,rig_name,quantity,price_ton,status,created_at,verified_at,transaction_hash").eq("telegram_id", user["telegram_id"]).order("created_at", desc=True).execute().data or []
    withdrawals = client.table("withdrawals").select("id,amount,status,created_at,wallet_address").eq("telegram_id", user["telegram_id"]).order("created_at", desc=True).execute().data or []
    contests = client.table("contest_submissions").select("id,post_url,contest_type,reward_amount,status,created_at,submission_date").eq("telegram_id", user["telegram_id"]).order("created_at", desc=True).execute().data or []
    items = []
    for x in payments:
        items.append({"id": x["id"], "type": "purchase", "title": f"{x['rig_name']} purchase ×{x['quantity']}", "amount": x["price_ton"], "unit": "TON", "status": "success" if x["status"] == "verified" else x["status"], "created_at": x["created_at"], "transaction_hash": x.get("transaction_hash")})
    for x in withdrawals:
        items.append({"id": x["id"], "type": "withdrawal", "title": "HYDRA withdrawal", "amount": x["amount"], "unit": "HYDRA", "status": "success" if x["status"] == "paid" else x["status"], "created_at": x["created_at"]})
    for x in contests:
        contest_status = "success" if x["status"] == "approved" else x["status"]
        items.append({"id": x["id"], "type": "contest", "title": ("Special contest" if x.get("contest_type") == "special" else "Promotion contest"), "amount": x["reward_amount"], "unit": "HYDRA", "status": contest_status, "created_at": x["created_at"], "post_url": x["post_url"]})
    items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return {"history": items}

@app.get("/admin/contest/submissions")
def admin_contests(admin=Depends(admin_user)):
    client = database()
    rows = client.table("contest_submissions").select("*").eq("status", "pending").order("created_at").execute().data or []
    ids = list({int(row["telegram_id"]) for row in rows})
    users = client.table("app_users").select("telegram_id,username,first_name,last_name").in_("telegram_id", ids).execute().data or [] if ids else []
    by_id = {int(u["telegram_id"]): {**u, "telegram_username": u.get("username")} for u in users}
    for row in rows:
        row["user"] = by_id.get(int(row["telegram_id"]), {"telegram_id": row["telegram_id"]})
    return {"submissions": rows}

@app.post("/admin/contest/{submission_id}/review")
def review_contest(submission_id: str, body: ReviewBody, admin=Depends(admin_user)):
    rows = database().table("contest_submissions").update({
        "status": "approved" if body.approved else "rejected", "admin_note": body.note,
        "reviewed_by": admin["telegram_id"], "reviewed_at": utcnow().isoformat()
    }).eq("id", submission_id).eq("status", "pending").execute().data or []
    if not rows:
        raise HTTPException(409, "Submission not found or already reviewed")
    return {"ok": True, "submission": rows[0], "reward": rows[0]["reward_amount"] if body.approved else "0"}

@app.get("/admin/withdrawals")
def admin_withdrawals(admin=Depends(admin_user)):
    rows = database().table("withdrawals").select("*").eq("status", "pending").order("created_at").execute().data or []
    return {"withdrawals": rows}

@app.post("/admin/withdrawals/{withdrawal_id}/review")
def review_withdrawal(withdrawal_id: str, body: ReviewBody, admin=Depends(admin_user)):
    status = "paid" if body.approved else "rejected"
    update = {"status": status, "admin_note": body.note, "reviewed_by": admin["telegram_id"], "reviewed_at": utcnow().isoformat()}
    if body.approved:
        update["paid_at"] = utcnow().isoformat()
    rows = database().table("withdrawals").update(update).eq("id", withdrawal_id).eq("status", "pending").execute().data or []
    if not rows:
        raise HTTPException(409, "Withdrawal not found or already reviewed")
    return {"ok": True, "withdrawal": rows[0]}


def notify_admins(kind: str, record: dict):
    if not ADMIN_BOT_TOKEN or not ADMIN_TELEGRAM_IDS:
        return
    if kind == "withdrawal":
        message = (f"🟡 HYDRA WITHDRAWAL\nAmount: {record.get('amount')} HYDRA\nWallet: {record.get('wallet_address')}\nID: {record.get('id')}\n\nApprove only after sending the payout.")
        prefix = "wd"
    else:
        message = (f"🏆 HYDRA {str(record.get('contest_type', 'regular')).upper()} CONTEST SUBMISSION\nPost: {record.get('post_url')}\nReward: {record.get('reward_amount')} HYDRA\nID: {record.get('id')}")
        prefix = "ct"
    keyboard = {"inline_keyboard": [[
        {"text": "✅ Approve", "callback_data": f"{prefix}:yes:{record['id']}"},
        {"text": "❌ Reject", "callback_data": f"{prefix}:no:{record['id']}"}
    ]]}
    try:
        with httpx.Client(timeout=8) as client:
            for admin_id in ADMIN_TELEGRAM_IDS:
                client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/sendMessage", json={"chat_id": admin_id, "text": message, "reply_markup": keyboard, "disable_web_page_preview": True})
    except Exception as exc:
        print(f"Admin notification failed: {exc}")


async def admin_bot_polling():
    offset = None
    async with httpx.AsyncClient(timeout=35) as client:
        while True:
            try:
                response = await client.get(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/getUpdates", params={"timeout": 25, "offset": offset})
                payload = response.json()
                for update in payload.get("result", []):
                    offset = update["update_id"] + 1
                    callback = update.get("callback_query")
                    message = update.get("message")
                    if message:
                        sender = str(message.get("from", {}).get("id", ""))
                        if sender in ADMIN_TELEGRAM_IDS and message.get("text", "").split()[0:1] in (["/start"], ["/help"], ["/pending"]):
                            cmd = message["text"].split()[0]
                            if cmd == "/pending":
                                w = database().table("withdrawals").select("*").eq("status", "pending").order("created_at").execute().data or []
                                c = database().table("contest_submissions").select("*").eq("status", "pending").order("created_at").execute().data or []
                                await client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/sendMessage", json={"chat_id": sender, "text": f"Pending withdrawals: {len(w)}\nPending contest submissions: {len(c)}"})
                                for kind, rows in (("wd", w), ("ct", c)):
                                    for row in rows:
                                        if kind == "wd":
                                            text_value = f"Withdrawal {row['id']}\n{row['amount']} HYDRA\n{row['wallet_address']}\nApprove only after payout is sent."
                                        else:
                                            text_value = f"Contest {row['id']}\n{row['post_url']}\nReward: {row['reward_amount']} HYDRA"
                                        markup = {"inline_keyboard": [[{"text": "✅ Approve", "callback_data": f"{kind}:yes:{row['id']}"}, {"text": "❌ Reject", "callback_data": f"{kind}:no:{row['id']}"}]]}
                                        await client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/sendMessage", json={"chat_id": sender, "text": text_value, "reply_markup": markup})
                            else:
                                await client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/sendMessage", json={"chat_id": sender, "text": "HYDRA admin bot ready. Use /pending to review withdrawals and contest submissions."})
                    if callback:
                        sender = str(callback.get("from", {}).get("id", ""))
                        data = callback.get("data", "").split(":")
                        result_text = "Not authorized."
                        if sender in ADMIN_TELEGRAM_IDS and len(data) == 3 and data[0] in ("wd", "ct") and data[1] in ("yes", "no"):
                            table = "withdrawals" if data[0] == "wd" else "contest_submissions"
                            status = ("paid" if data[1] == "yes" else "rejected") if data[0] == "wd" else ("approved" if data[1] == "yes" else "rejected")
                            update_fields = {"status": status, "admin_note": "Reviewed in admin bot", "reviewed_by": int(sender), "reviewed_at": utcnow().isoformat()}
                            if data[0] == "wd" and data[1] == "yes": update_fields["paid_at"] = utcnow().isoformat()
                            rows = database().table(table).update(update_fields).eq("id", data[2]).eq("status", "pending").execute().data or []
                            result_text = f"Updated: {status}" if rows else "This item was already reviewed or no longer exists."
                        await client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/answerCallbackQuery", json={"callback_query_id": callback["id"], "text": result_text, "show_alert": False})
                        if callback.get("message"):
                            await client.post(f"https://api.telegram.org/bot{ADMIN_BOT_TOKEN}/editMessageReplyMarkup", json={"chat_id": callback["message"]["chat"]["id"], "message_id": callback["message"]["message_id"], "reply_markup": {"inline_keyboard": []}})
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                print(f"Admin bot polling error: {exc}")
                await asyncio.sleep(4)

@app.on_event("startup")
async def startup():
    global _admin_poll_task
    if ADMIN_BOT_TOKEN:
        _admin_poll_task = asyncio.create_task(admin_bot_polling())

@app.on_event("shutdown")
async def shutdown():
    global _admin_poll_task
    if _admin_poll_task:
        _admin_poll_task.cancel()
        try:
            await _admin_poll_task
        except asyncio.CancelledError:
            pass
        _admin_poll_task = None

    # The custom synchronous HTTPX client is owned by this application.
    if _supabase_http is not None:
        _supabase_http.close()
