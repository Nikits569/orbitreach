from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import time
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from pydantic import BaseModel, field_validator
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import Base, engine, get_db
from app.models import ScanCache, ScanLog, UnlockedReport
from app.scanner import SCHEMA_VERSION, scan_domain

load_dotenv()

CACHE_TTL_HOURS = 6
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
VALUABLE_EMAIL_CATEGORIES = {"direct", "historical", "dns"}

PADDLE_WEBHOOK_SECRET = os.getenv("PADDLE_WEBHOOK_SECRET", "").strip()
PADDLE_PRICE_ID = os.getenv("PADDLE_PRICE_ID", "pri_01ma4ne1d4q745fxfpwgdjevpb").strip()


def normalize_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if not domain:
        return "***"
    shown = local[:2] if len(local) > 3 else local[:1]
    return f"{shown}***@{domain}"


def mask_phone(phone: str) -> str:
    digits = [c for c in phone if c.isdigit()]
    if len(digits) <= 4:
        return "***"
    prefix = "+" if phone.strip().startswith("+") else ""
    return f"{prefix}{''.join(digits[:2])} *** *** {''.join(digits[-2:])}"


def mask_url(url: str) -> str:
    parsed = urlparse(url if url.startswith("http") else f"https://{url}")
    host = parsed.netloc or parsed.path.split("/")[0]
    return f"{host}/***"


def verify_paddle_signature(raw_body: bytes, sig_header: str, secret: str) -> bool:
    if not secret or not sig_header:
        return False
    parts = {}
    for item in sig_header.split(";"):
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
    ts, h1 = parts.get("ts"), parts.get("h1")
    if not ts or not h1:
        return False
    signed = f"{ts}:".encode("utf-8") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, h1)


def format_report_email(domain: str, report: dict[str, Any]) -> str:
    lines = [f"Полный отчёт по домену: {domain}", "=" * 40, ""]

    all_emails = report.get("all_emails") or []
    if all_emails:
        lines.append(f"EMAILS ({len(all_emails)}):")
        for item in all_emails:
            src = item.get("source", "")
            cat = item.get("category", "")
            conf = item.get("confidence")
            suffix = f" ({cat}, {src}" + (f", {conf}%" if conf else "") + ")"
            lines.append(f"  - {item.get('email')}{suffix}")
        lines.append("")

    phones = report.get("phones") or []
    if phones:
        lines.append(f"PHONES ({len(phones)}):")
        for p in phones:
            lines.append(f"  - {p}")
        lines.append("")

    socials = report.get("socials") or []
    if socials:
        lines.append(f"SOCIALS ({len(socials)}):")
        for s in socials:
            lines.append(f"  - {s}")
        lines.append("")

    li_profiles = report.get("linkedin_profiles") or []
    if li_profiles:
        lines.append(f"LINKEDIN PROFILES ({len(li_profiles)}):")
        for p in li_profiles:
            lines.append(f"  - {p.get('name') or p.get('url')} — {p.get('url')}")
        lines.append("")

    entities = report.get("legal_entities") or []
    if entities:
        lines.append(f"LEGAL ENTITIES ({len(entities)}):")
        for e in entities:
            lines.append(f"  - {e}")
        lines.append("")

    tax_ids = report.get("tax_ids") or []
    if tax_ids:
        lines.append(f"TAX IDS ({len(tax_ids)}):")
        for t in tax_ids:
            lines.append(f"  - {t}")
        lines.append("")

    reg = report.get("registrar_contact") or {}
    if reg.get("name") or reg.get("email") or reg.get("phone"):
        lines.append("REGISTRAR:")
        if reg.get("name"):
            lines.append(f"  - Name: {reg['name']}")
        if reg.get("email"):
            lines.append(f"  - Email: {reg['email']}")
        if reg.get("phone"):
            lines.append(f"  - Phone: {reg['phone']}")
        lines.append("")

    return "\n".join(lines)


def send_report_email(to_email: str, domain: str, report: dict[str, Any]) -> None:
    host = os.getenv("SMTP_HOST", "").strip()
    port = int(os.getenv("SMTP_PORT", "465"))
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASS", "").strip()
    sender = os.getenv("SMTP_FROM", user).strip()
    if not (host and user and password and to_email):
        return

    msg = EmailMessage()
    msg["Subject"] = f"ORBITREACH — полный отчёт по {domain}"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(format_report_email(domain, report))

    with smtplib.SMTP(host, port) as smtp:
        smtp.starttls()
        smtp.login(user, password)
        smtp.send_message(msg)


async def fetch_paddle_customer_email(customer_id: str | None) -> str | None:
    api_key = os.getenv("PADDLE_API_KEY", "").strip()
    base = os.getenv("PADDLE_API_BASE", "https://sandbox-api.paddle.com").rstrip("/")
    if not (api_key and customer_id):
        return None
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get(
            f"{base}/customers/{customer_id}",
            headers={"Authorization": f"Bearer {api_key}"},
        )
        if r.status_code == 200:
            return r.json().get("data", {}).get("email")
    return None


async def is_domain_unlocked(domain: str, request: Request, db: AsyncSession) -> bool:
    cookie_name = f"unlock_{domain.replace('.', '_')}"
    token = request.cookies.get(cookie_name) or request.headers.get("X-Unlock-Token")
    if not token:
        return False
    row = await db.scalar(
        select(UnlockedReport).where(
            UnlockedReport.domain == domain,
            UnlockedReport.unlock_token == token,
            UnlockedReport.status == "paid",
        )
    )
    return row is not None


def apply_paywall(report: dict[str, Any], unlocked: bool = False) -> dict[str, Any]:
    data = deepcopy(report)

    all_emails = data.get("all_emails", [])
    phones = data.get("phones", [])
    socials = data.get("socials", [])
    linkedin_profiles = data.get("linkedin_profiles", [])
    linkedin_companies = data.get("linkedin_companies", [])
    legal_entities = data.get("legal_entities", [])
    tax_ids = data.get("tax_ids", [])
    analytics_ids = (data.get("details", {}).get("web_wayback", {}) or {}).get("analytics_ids", [])

    preview = {
        "direct_emails": sum(1 for e in all_emails if e.get("category") == "direct"),
        "historical_emails": sum(1 for e in all_emails if e.get("category") == "historical"),
        "dns_emails": sum(1 for e in all_emails if e.get("category") == "dns"),
        "phones": len(phones),
        "socials": len(socials),
        "linkedin_profiles": len(linkedin_profiles),
        "linkedin_companies": len(linkedin_companies),
        "legal_entities": len(legal_entities),
        "tax_ids": len(tax_ids),
        "analytics_ids": len(analytics_ids),
    }

    has_valuable = any([
        preview["direct_emails"],
        preview["historical_emails"],
        preview["phones"],
    ])
    data["unlock_preview"] = preview

    if unlocked or not has_valuable:
        data["locked"] = False
        for item in all_emails:
            item["masked"] = False
        return data

    masked_emails = []
    for item in all_emails:
        entry = dict(item)
        if entry.get("category") in VALUABLE_EMAIL_CATEGORIES:
            entry["email"] = mask_email(entry["email"])
            entry["masked"] = True
        else:
            entry["masked"] = False
        masked_emails.append(entry)

    data["all_emails"] = masked_emails
    data["phones"] = [mask_phone(p) for p in phones]
    data["socials"] = [mask_url(s) for s in socials]

    # Вычищаем сырые контакты, чтобы их нельзя было подсмотреть через DevTools
    data["contacts"] = []
    data["historical_contacts"] = []
    if "details" in data:
        if "rdap_whois" in data["details"]:
            data["details"]["rdap_whois"]["contacts"] = []
        if "dns" in data["details"]:
            data["details"]["dns"]["contacts"] = []
            data["details"]["dns"]["soa_rname"] = None
        if "web_wayback" in data["details"]:
            data["details"]["web_wayback"]["contacts"] = []
            data["details"]["web_wayback"]["phones"] = []
            data["details"]["web_wayback"]["socials"] = []
            data["details"]["web_wayback"]["analytics_ids"] = []

    data["locked"] = True
    return data


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(title="DomainKnock API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # На проде заменить на твой домен
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).resolve().parent.parent

app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


class ScanRequest(BaseModel):
    domain: str
    force_refresh: bool = False

    @field_validator("domain")
    @classmethod
    def check_domain(cls, v: str) -> str:
        d = normalize_domain(v)
        if not DOMAIN_RE.match(d):
            raise ValueError("Некорректное доменное имя")
        return d


class CheckoutRequest(BaseModel):
    domain: str

    @field_validator("domain")
    @classmethod
    def check_domain(cls, v: str) -> str:
        d = normalize_domain(v)
        if not DOMAIN_RE.match(d):
            raise ValueError("Некорректное доменное имя")
        return d


@app.get("/")
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/checkout")
async def create_checkout(
    body: CheckoutRequest,
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    token = secrets.token_urlsafe(32)
    db.add(UnlockedReport(
        domain=body.domain,
        unlock_token=token,
        status="pending",
    ))
    await db.commit()

    cookie_name = f"unlock_{body.domain.replace('.', '_')}"
    resp = JSONResponse({
        "domain": body.domain,
        "unlock_token": token,
        "price_id": PADDLE_PRICE_ID,
    })
    resp.set_cookie(
        key=cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 30,
    )
    return resp


@app.post("/api/webhooks/paddle")
async def paddle_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> dict[str, bool]:
    raw = await request.body()
    sig = request.headers.get("Paddle-Signature", "")
    if not verify_paddle_signature(raw, sig, PADDLE_WEBHOOK_SECRET):
        raise HTTPException(status_code=400, detail="Invalid signature")

    event = json.loads(raw)
    if event.get("event_type") == "transaction.completed":
        data = event.get("data", {})
        custom = data.get("custom_data") or {}
        token = custom.get("unlock_token")
        txn_id = data.get("id")
        customer_id = data.get("customer_id")

        if token:
            row = await db.scalar(
                select(UnlockedReport).where(UnlockedReport.unlock_token == token)
            )
            if row and row.status != "paid":
                row.status = "paid"
                row.paddle_txn_id = txn_id
                await db.commit()

                cached = await db.scalar(
                    select(ScanCache).where(ScanCache.domain == row.domain)
                )
                report_payload = cached.payload if cached else None
                customer_email = await fetch_paddle_customer_email(customer_id)

                if report_payload and customer_email:
                    background_tasks.add_task(
                        send_report_email,
                        customer_email,
                        row.domain,
                        report_payload,
                    )

    return {"ok": True}


@app.post("/api/scan")
async def api_scan(
    body: ScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    t0 = time.perf_counter()
    now = datetime.now(timezone.utc)
    unlocked = await is_domain_unlocked(body.domain, request, db)

    if not body.force_refresh:
        cached = await db.scalar(
            select(ScanCache).where(ScanCache.domain == body.domain, ScanCache.expires_at > now)
        )
        if cached and cached.payload.get("schema_version") == SCHEMA_VERSION:
            dt_ms = int((time.perf_counter() - t0) * 1000)
            summary = cached.payload.get("summary", {})
            db.add(ScanLog(
                domain=body.domain,
                duration_ms=dt_ms,
                cache_hit=True,
                direct_contacts_found=summary.get("direct_contacts", 0),
                is_parked=summary.get("is_parked", False),
            ))
            await db.commit()
            return apply_paywall(
                {"cache_hit": True, "duration_ms": dt_ms, **cached.payload},
                unlocked=unlocked,
            )

    try:
        result = await scan_domain(body.domain)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Scan failed: {type(exc).__name__}") from exc

    dt_ms = int((time.perf_counter() - t0) * 1000)
    expires_at = now + timedelta(hours=CACHE_TTL_HOURS)

    await db.execute(delete(ScanCache).where(ScanCache.domain == body.domain))
    db.add(ScanCache(domain=body.domain, payload=result, expires_at=expires_at))

    summary = result.get("summary", {})
    db.add(ScanLog(
        domain=body.domain,
        duration_ms=dt_ms,
        cache_hit=False,
        direct_contacts_found=summary.get("direct_contacts", 0),
        is_parked=summary.get("is_parked", False),
    ))
    await db.commit()

    return apply_paywall(
        {"cache_hit": False, "duration_ms": dt_ms, **result},
        unlocked=unlocked,
    )


@app.get("/api/scan")
async def api_scan_get(
    request: Request,
    domain: str = Query(..., min_length=4),
    force_refresh: bool = False,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await api_scan(
        ScanRequest(domain=domain, force_refresh=force_refresh),
        request=request,
        db=db,
    )