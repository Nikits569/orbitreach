import asyncio
from datetime import datetime, timezone
import json
import re
import sys
from typing import Any
import httpx
import whois

PROXY_KEYWORDS = (
    "privacyprotect",
    "whoisguard",
    "privacyguardian",
    "contactprivacy",
    "withheldforprivacy",
    "domainsbyproxy",
    "domains by proxy",
    "registration private",
    "proxy",
    "redacted",
    "gdpr",
    "anonym",
    "protecteddomain",
    "identity-protect",
    "data protected",
)

ABUSE_PREFIXES = (
    "abuse@",
    "hostmaster@",
    "postmaster@",
    "noreply@",
    "no-reply@",
    "support@",
    "whois@",
    "whoiscontact@",
    "registrar@",
    "compliance@",
    "legal@",
)

IGNORE_REMARK_URL_DOMAINS = ("icann.org", "internic.net", "iana.org")

PARKING_NS_MAP = {
    "cashparking": "GoDaddy CashParking",
    "sedoparking": "Sedo",
    "bodis": "Bodis",
    "dan.com": "Dan.com",
    "afternic": "Afternic",
    "parkingcrew": "ParkingCrew",
    "above.com": "Above.com",
    "domainmarket": "DomainMarket",
    "hugedomains": "HugeDomains",
    "undeveloped": "Dan.com",
    "ns1.dyna-ns.net": "Dynadot Parking",
    "ns2.dyna-ns.net": "Dynadot Parking",
}


def clean_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def detect_parking(nameservers: list[str]) -> tuple[bool, str | None]:
    joined = " ".join(nameservers).lower()
    for pattern, provider in PARKING_NS_MAP.items():
        if pattern in joined:
            return True, provider
    return False, None


def compute_domain_age_years(created_at: str | None) -> float | None:
    if not created_at:
        return None
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(created_at))
    if not m:
        return None
    try:
        dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - dt).days
        return round(max(age_days, 0) / 365.25, 1)
    except ValueError:
        return None


def classify_email(email: str) -> tuple[str, int]:
    email_low = email.strip().lower()
    if any(word in email_low for word in ("redacted", "not disclosed", "none", "select request")):
        return "redacted", 0
    if email_low.startswith(ABUSE_PREFIXES):
        return "abuse", 10
    if any(kw in email_low for kw in PROXY_KEYWORDS):
        return "proxy", 45
    return "direct", 85


def _extract_vcard_text(value: Any) -> str | None:
    if isinstance(value, str):
        val = value.strip()
        return val or None
    if isinstance(value, list):
        parts = [str(p).strip() for p in value if isinstance(p, str) and str(p).strip()]
        return ", ".join(parts) if parts else None
    return None


def parse_vcard(vcard_array: list[Any]) -> dict[str, str | None]:
    result = {"name": None, "org": None, "email": None, "phone": None, "address": None}
    if not vcard_array or len(vcard_array) < 2:
        return result

    for entry in vcard_array[1]:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        field, value = entry[0], entry[3]
        val = _extract_vcard_text(value)
        if not val:
            continue

        if field == "fn":
            result["name"] = val
        elif field == "org":
            result["org"] = val
        elif field == "email":
            result["email"] = val
        elif field == "tel":
            result["phone"] = val.replace("tel:", "").strip()
        elif field == "adr":
            result["address"] = val

    return result


def parse_rdap_payload(
    data: dict[str, Any],
    out: dict[str, Any],
    source_label: str,
    seen_emails: set[str],
    seen_entities: set[tuple[str | None, ...]],
) -> list[str]:
    related_urls: list[str] = []

    if data.get("status"):
        out["status"] = list(dict.fromkeys(out["status"] + data.get("status", [])))

    ns_list = [
        ns.get("ldhName", "").lower().rstrip(".")
        for ns in data.get("nameservers", [])
        if ns.get("ldhName")
    ]
    if ns_list:
        out["nameservers"] = list(dict.fromkeys(out["nameservers"] + ns_list))

    for event in data.get("events", []):
        action = event.get("eventAction")
        date_val = event.get("eventDate")
        if action == "registration" and not out["created_at"]:
            out["created_at"] = date_val
        elif action == "expiration" and not out["expires_at"]:
            out["expires_at"] = date_val
        elif action == "last changed" and not out["updated_at"]:
            out["updated_at"] = date_val

    for remark in data.get("remarks", []):
        title = str(remark.get("title", "")).lower()
        desc = " ".join(str(x) for x in remark.get("description", [])).lower()
        combined = f"{title} {desc}"
        if any(w in combined for w in ("redact", "gdpr", "privacy", "not disclosed", "withheld")):
            out["is_redacted"] = True
        for url in re.findall(r"https?://[^\s)\]>]+", desc):
            url = url.rstrip(".,;:")
            if any(skip in url for skip in IGNORE_REMARK_URL_DOMAINS):
                continue
            if url not in out["contact_urls"]:
                out["contact_urls"].append(url)

    for link in data.get("links", []):
        rel = str(link.get("rel", "")).lower()
        href = link.get("href", "")
        if not href:
            continue
        if rel == "related" and "rdap" in href.lower():
            related_urls.append(href)
        elif any(k in href.lower() for k in ("whois", "contact", "inquiry")):
            if not any(skip in href.lower() for skip in IGNORE_REMARK_URL_DOMAINS):
                if href not in out["contact_urls"]:
                    out["contact_urls"].append(href)

    def walk_entities(entities: list[dict[str, Any]]) -> None:
        for ent in entities:
            roles = ent.get("roles", [])
            vcard = parse_vcard(ent.get("vcardArray", []))

            for link in ent.get("links", []):
                href = link.get("href", "")
                if href and any(k in href.lower() for k in ("contact", "whois", "inquiry")):
                    if not any(skip in href.lower() for skip in IGNORE_REMARK_URL_DOMAINS):
                        if href not in out["contact_urls"]:
                            out["contact_urls"].append(href)

            if "registrar" in roles:
                if (vcard["name"] or vcard["org"]) and not out["registrar"]["name"]:
                    out["registrar"]["name"] = vcard["name"] or vcard["org"]
                if vcard["email"] and "abuse" in vcard["email"].lower():
                    out["registrar"]["abuse_email"] = vcard["email"]
                if vcard["phone"] and not out["registrar"]["abuse_phone"]:
                    out["registrar"]["abuse_phone"] = vcard["phone"]

            if any(r in roles for r in ("registrant", "administrative", "technical", "billing", "abuse")):
                role = roles[0]
                email = vcard["email"]

                if email:
                    kind, score = classify_email(email)
                    if kind == "redacted":
                        out["is_redacted"] = True
                    elif role == "abuse" or kind == "abuse":
                        if not out["registrar"]["abuse_email"]:
                            out["registrar"]["abuse_email"] = email
                        if vcard["phone"] and not out["registrar"]["abuse_phone"]:
                            out["registrar"]["abuse_phone"] = vcard["phone"]
                    elif email.lower() not in seen_emails:
                        seen_emails.add(email.lower())
                        if kind == "proxy":
                            out["is_redacted"] = True
                        out["contacts"].append({
                            "role": role,
                            "name": vcard["name"],
                            "email": email,
                            "phone": vcard["phone"],
                            "org": vcard["org"],
                            "address": vcard["address"],
                            "kind": kind,
                            "source": source_label,
                            "confidence": score,
                        })
                elif role == "abuse":
                    if vcard["phone"] and not out["registrar"]["abuse_phone"]:
                        out["registrar"]["abuse_phone"] = vcard["phone"]
                elif vcard["org"] or vcard["phone"] or vcard["name"]:
                    dedup_key = (role, vcard["name"], vcard["org"], vcard["phone"])
                    if dedup_key not in seen_entities:
                        seen_entities.add(dedup_key)
                        meta_text = f"{vcard['name'] or ''} {vcard['org'] or ''}".lower()
                        is_privacy_org = any(kw in meta_text for kw in PROXY_KEYWORDS)

                        if is_privacy_org:
                            out["is_redacted"] = True
                            out["contacts"].append({
                                "role": role,
                                "name": vcard["name"],
                                "email": None,
                                "phone": vcard["phone"],
                                "org": vcard["org"],
                                "address": vcard["address"],
                                "kind": "proxy",
                                "source": source_label,
                                "confidence": 20,
                            })
                        else:
                            out["contacts"].append({
                                "role": role,
                                "name": vcard["name"],
                                "email": None,
                                "phone": vcard["phone"],
                                "org": vcard["org"],
                                "address": vcard["address"],
                                "kind": "org_only",
                                "source": source_label,
                                "confidence": 60,
                            })

            if ent.get("entities"):
                walk_entities(ent["entities"])

    walk_entities(data.get("entities", []))
    return related_urls


async def fetch_rdap(domain: str, timeout: float = 4.5) -> dict[str, Any]:
    url = f"https://rdap.org/domain/{domain}"
    out: dict[str, Any] = {
        "domain": domain,
        "available": None,
        "created_at": None,
        "updated_at": None,
        "expires_at": None,
        "domain_age_years": None,
        "status": [],
        "nameservers": [],
        "is_parked": False,
        "parking_provider": None,
        "registrar": {
            "name": None,
            "abuse_email": None,
            "abuse_phone": None,
        },
        "contacts": [],
        "contact_urls": [],
        "is_redacted": False,
        "raw_checked": ["rdap"],
    }

    seen_emails: set[str] = set()
    seen_entities: set[tuple[str | None, ...]] = set()
    headers = {"Accept": "application/rdap+json, application/json"}

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers=headers) as client:
        resp = await client.get(url)
        if resp.status_code != 200:
            out["raw_checked"].append(f"rdap_http_{resp.status_code}")
            return out

        base_url = str(resp.url)
        data = resp.json()
        related_urls = parse_rdap_payload(
            data, out, source_label="rdap", seen_emails=seen_emails, seen_entities=seen_entities
        )

        for rel_url in related_urls:
            if rel_url.rstrip("/") == base_url.rstrip("/"):
                continue
            try:
                rel_resp = await client.get(rel_url)
                out["raw_checked"].append("rdap_related")
                if rel_resp.status_code == 200:
                    parse_rdap_payload(
                        rel_resp.json(),
                        out,
                        source_label="rdap_registrar",
                        seen_emails=seen_emails,
                        seen_entities=seen_entities,
                    )
                else:
                    out["raw_checked"].append(f"rdap_related_http_{rel_resp.status_code}")
            except Exception:
                out["raw_checked"].append("rdap_related_failed")
            break

    return out


async def raw_whois_query(domain: str, server: str, timeout: float = 4.0) -> str:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout=timeout)
    writer.write(f"{domain}\r\n".encode("utf-8"))
    await writer.drain()
    data = await asyncio.wait_for(reader.read(65536), timeout=timeout)
    writer.close()
    await writer.wait_closed()
    return data.decode("utf-8", errors="ignore")


def parse_sk_whois(raw: str, out: dict[str, Any]) -> None:
    if "domain not found" in raw.lower():
        out["available"] = True
        return

    out["available"] = False
    section = "domain"

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue

        key, val = stripped.split(":", 1)
        key, val = key.strip().lower(), val.strip()

        if key in ("domain registrant", "registrant", "domain holder"):
            section = "registrant"
            continue
        if key in ("registrar",):
            section = "registrar"
            if val and not out["registrar"]["name"]:
                out["registrar"]["name"] = val
            continue
        if "admin" in key:
            section = "admin"
            continue
        if "tech" in key:
            section = "tech"
            continue
        if key in ("contact", "contacts"):
            section = "contact"
            continue

        if not val:
            continue

        if section == "domain":
            if key == "created" and not out["created_at"]:
                out["created_at"] = val
            elif key == "valid until" and not out["expires_at"]:
                out["expires_at"] = val
            elif key == "updated" and not out["updated_at"]:
                out["updated_at"] = val
            elif key == "domain status":
                out["status"].append(val)
            elif key == "nameserver":
                ns = val.lower().rstrip(".")
                if ns not in out["nameservers"]:
                    out["nameservers"].append(ns)
        elif section == "registrar":
            if key == "name" and not out["registrar"]["name"]:
                out["registrar"]["name"] = val
            elif key == "email":
                out["registrar"]["abuse_email"] = val
            elif key == "phone" and not out["registrar"]["abuse_phone"]:
                out["registrar"]["abuse_phone"] = val
        elif section in ("registrant", "admin", "tech", "contact"):
            if key == "email":
                kind, score = classify_email(val)
                if kind == "redacted":
                    out["is_redacted"] = True
                elif kind != "abuse":
                    out["contacts"].append({
                        "role": section,
                        "name": None,
                        "email": val,
                        "phone": None,
                        "org": None,
                        "address": None,
                        "kind": kind,
                        "source": "whois_sk_nic",
                        "confidence": score,
                    })


def _whois_sync(domain: str) -> dict[str, Any]:
    w = whois.whois(domain)
    emails = w.emails
    if isinstance(emails, str):
        emails = [emails]
    return {
        "registrar": w.registrar,
        "org": getattr(w, "org", None),
        "name": getattr(w, "name", None),
        "emails": list(set(emails or [])),
        "creation_date": str(w.creation_date) if w.creation_date else None,
        "expiration_date": str(w.expiration_date) if w.expiration_date else None,
    }


async def run_layer1(domain: str) -> dict[str, Any]:
    domain = clean_domain(domain)

    try:
        result = await fetch_rdap(domain)
    except Exception:
        result = {
            "domain": domain,
            "available": None,
            "created_at": None,
            "updated_at": None,
            "expires_at": None,
            "domain_age_years": None,
            "status": [],
            "nameservers": [],
            "is_parked": False,
            "parking_provider": None,
            "registrar": {"name": None, "abuse_email": None, "abuse_phone": None},
            "contacts": [],
            "contact_urls": [],
            "is_redacted": False,
            "raw_checked": ["rdap_failed"],
        }

    if domain.endswith(".sk") and not result["created_at"] and not result["contacts"]:
        try:
            sk_raw = await raw_whois_query(domain, "whois.sk-nic.sk")
            result["raw_checked"].append("whois_sk_nic")
            parse_sk_whois(sk_raw, result)
        except Exception:
            result["raw_checked"].append("whois_sk_failed")

    has_direct_contact = any(c["kind"] == "direct" for c in result["contacts"])
    has_rdap_related = "rdap_related" in result["raw_checked"]

    if (
        not has_direct_contact
        and not has_rdap_related
        and result["available"] is not True
        and "whois_sk_nic" not in result["raw_checked"]
    ):
        try:
            w_data = await asyncio.to_thread(_whois_sync, domain)
            result["raw_checked"].append("whois_fallback")
            if not result["registrar"]["name"] and w_data["registrar"]:
                result["registrar"]["name"] = w_data["registrar"]

            existing = {c["email"].lower() for c in result["contacts"] if c.get("email")}
            for email in w_data["emails"]:
                kind, score = classify_email(email)
                if kind == "redacted":
                    result["is_redacted"] = True
                elif kind != "abuse" and email.lower() not in existing:
                    if kind == "proxy":
                        result["is_redacted"] = True
                    result["contacts"].append({
                        "role": "whois",
                        "name": w_data["name"],
                        "email": email,
                        "phone": None,
                        "org": w_data["org"],
                        "address": None,
                        "kind": kind,
                        "source": "whois",
                        "confidence": score,
                    })
        except Exception:
            result["raw_checked"].append("whois_failed")

    is_parked, provider = detect_parking(result["nameservers"])
    result["is_parked"] = is_parked
    result["parking_provider"] = provider
    result["domain_age_years"] = compute_domain_age_years(result.get("created_at"))

    has_direct_contact = any(c["kind"] == "direct" for c in result["contacts"])
    reg_name = (result["registrar"]["name"] or "").lower()
    if "godaddy" in reg_name and not has_direct_contact:
        gd_url = f"https://www.godaddy.com/whois/results.aspx?domain={domain}"
        if gd_url not in result["contact_urls"]:
            result["contact_urls"].append(gd_url)

    if not result["contacts"] and (result["created_at"] or result["registrar"]["name"]):
        result["is_redacted"] = True

    if result["available"] is None and (result["created_at"] or result["registrar"]["name"]):
        result["available"] = False

    result["contacts"].sort(key=lambda x: x["confidence"], reverse=True)
    return result


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "yogastudio.com"
    print(json.dumps(asyncio.run(run_layer1(target)), ensure_ascii=False, indent=2))