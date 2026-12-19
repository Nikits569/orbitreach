import asyncio
import json
import re
import sys
from typing import Any

from app.inspections.layer1 import run_layer1
from app.inspections.layer2 import run_layer2
from app.inspections.layer3 import run_layer3
from app.inspections.layer4 import probe_subdomains, run_layer4
from app.inspections.layer5 import run_layer5

SCHEMA_VERSION = 9

PRIVACY_KEYWORDS = (
    "privacy", "proxy", "redacted", "whoisguard", "withheld",
    "super privacy", "domains by proxy", "perfect privacy",
    "contact privacy", "data protected", "gdpr", "identity protect",
)

TECH_EMAIL_PREFIXES = (
    "rua", "ruf", "dmarc", "dns-admin", "dnsadmin", "hostmaster",
    "postmaster", "noc", "abuse", "security", "domain.operations",
    "domains", "registrar", "registry", "support", "helpdesk", "legal",
    "compliance", "privacy", "whois", "whoiscontact", "noreply", "no-reply", "admin",
    "osobnyudaj", "osobny-udaj", "gdpr", "dpo", "iod",
)


INFRA_DOMAIN_KEYWORDS = (
    "guardeddns", "cloudflare", "awsdns", "googledomains", "1und1",
    "ionos", "godaddy", "namecheap", "tucows", "web.com", "networksolutions",
    "dynadot", "porkbun", "cloudflare-dns", "route53", "azure-dns",
    "dnsmadeeasy", "ultradns", "ns1", "wixdns", "squarespace",
    "shopify", "automattic", "wordpress", "hostinger", "ovh", "websupport",
    "dmarc.", "postmarkapp.com",
)

SOCIAL_SKIP_PARTS = (
    "/status/",
    "/discussions/",
    "/issues/",
    "/pull/",
    "/share",
    "/intent/",
    "/sharer",
    "/feed/",
    "/posts/",
)

PERSONAL_LOCAL_RE = re.compile(r"^[a-z]{2,}\.[a-z]{2,}$")

REGISTRAR_CONTACT_URLS = {
    "dynadot": "https://www.dynadot.com/domain/whois",
    "webs-0001": "https://www.websupport.sk/kontakt/",
    "websupport": "https://www.websupport.sk/kontakt/",
    "ionos": "https://www.ionos.com/whois-lookup",
    "1&1": "https://www.ionos.com/whois-lookup",
    "namecheap": "https://www.namecheap.com/domains/whois/result?domain={domain}",
    "godaddy": "https://www.godaddy.com/whois/results.aspx?domain={domain}",
    "cloudflare": "https://www.cloudflare.com/abuse/form",
}


def clean_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def root_domain(host: str) -> str:
    parts = [p for p in clean_domain(host).split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_infra_domains(l1: dict[str, Any], l2: dict[str, Any], target_domain: str) -> set[str]:
    target_root = root_domain(target_domain)
    infra: set[str] = set()

    reg = l1.get("registrar") or {}
    abuse_email = (reg.get("abuse_email") or "").strip().lower()
    if "@" in abuse_email:
        rd = root_domain(abuse_email.split("@", 1)[1])
        if rd and rd != target_root:
            infra.add(rd)

    for key in ("ns", "nameservers", "ns_records"):
        vals = l2.get(key) or []
        if isinstance(vals, list):
            for ns in vals:
                if isinstance(ns, str) and "." in ns:
                    nd = root_domain(ns)
                    if nd and nd != target_root:
                        infra.add(nd)

    return infra


def is_privacy_contact(c: dict[str, Any]) -> bool:
    blob = " ".join([
        str(c.get("name") or ""),
        str(c.get("org") or ""),
        str(c.get("email") or ""),
    ]).lower()
    return any(kw in blob for kw in PRIVACY_KEYWORDS)


def is_infra_domain(email_domain: str, dynamic_infra: set[str] | None = None) -> bool:
    low = email_domain.lower()
    rd = root_domain(low)
    if dynamic_infra and rd in dynamic_infra:
        return True
    return any(kw in low for kw in INFRA_DOMAIN_KEYWORDS)


def is_tech_local(local: str) -> bool:
    low = local.lower()
    return low in TECH_EMAIL_PREFIXES or low.startswith(("dmarc", "dns-", "dns_", "abuse", "noreply", "no-reply"))


def is_personal_like_email(email: str, dynamic_infra: set[str] | None = None) -> bool:
    local, _, email_domain = email.partition("@")
    if not email_domain or is_tech_local(local):
        return False
    if any(kw in email_domain.lower() for kw in INFRA_DOMAIN_KEYWORDS):
        return False
    return bool(PERSONAL_LOCAL_RE.match(local))


def classify_and_score_email(
    email: str,
    category: str,
    source: str,
    confidence: int,
    dynamic_infra: set[str] | None = None,
) -> tuple[str, int]:
    local, _, email_domain = email.partition("@")
    if not email_domain:
        return category, confidence

    if category in ("proxy", "suggested"):
        return category, confidence

    if source == "dns_dmarc" or "dmarc." in email_domain.lower():
        return "dns", min(confidence, 25)

    if source == "rdap_registrar" or category == "registrar":
        if is_personal_like_email(email, dynamic_infra):
            return "direct", max(confidence, 75)
        return "registrar", min(confidence, 30)

    if is_personal_like_email(email, dynamic_infra):
        return category, max(confidence, 75)

    if is_tech_local(local) and source in ("dns_dmarc", "dns_soa", "dns_txt", "dns"):
        return "dns", min(confidence, 35)

    if is_infra_domain(email_domain, dynamic_infra):
        if source in ("dns_dmarc", "dns_soa", "dns_txt", "dns"):
            return "dns", min(confidence, 30)
        return "registrar", min(confidence, 30)

    if is_tech_local(local):
        if source.startswith("live_"):
            return category, min(confidence, 60)
        return "dns", min(confidence, 35)

    return category, confidence


def _normalize_layer_contacts(
    contacts: list[dict[str, Any]],
    dynamic_infra: set[str] | None = None,
) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for raw in contacts:
        c = dict(raw)
        email = (c.get("email") or "").strip().lower()
        if email:
            kind, conf = classify_and_score_email(
                email,
                str(c.get("kind") or "direct"),
                str(c.get("source") or "scan"),
                int(c.get("confidence", 50)),
                dynamic_infra=dynamic_infra,
            )
            c["kind"] = kind
            c["confidence"] = conf
        normalized.append(c)
    return normalized


def dedupe_phones(raw_phones: list[str]) -> list[str]:
    by_digits: dict[str, str] = {}
    for raw in raw_phones:
        p = str(raw).strip()
        digits = "".join(ch for ch in p if ch.isdigit())
        if len(digits) < 6:
            continue
        existing = by_digits.get(digits)
        if not existing:
            by_digits[digits] = p
        elif p.startswith("+") and not existing.startswith("+"):
            by_digits[digits] = p
    return sorted(by_digits.values())


def dedupe_strings_ci(items: list[str], limit: int = 8) -> list[str]:
    seen: dict[str, str] = {}
    for raw in items:
        s = re.sub(r"\s+", " ", str(raw or "")).strip()
        if not s:
            continue
        key = s.lower()
        if key not in seen:
            seen[key] = s
    return sorted(seen.values())[:limit]


def dedupe_socials(raw_socials: list[str], limit: int = 10) -> list[str]:
    cleaned: set[str] = set()
    for raw in raw_socials:
        u = str(raw or "").strip().split("?", 1)[0].split("#", 1)[0].rstrip("/").lower()
        if not u or any(skip in u for skip in SOCIAL_SKIP_PARTS):
            continue
        cleaned.add(u)
    return sorted(cleaned)[:limit]


def get_registrar_urls(registrar_name: str | None, domain: str) -> list[str]:
    if not registrar_name:
        return []
    low = registrar_name.lower()
    for key, tpl in REGISTRAR_CONTACT_URLS.items():
        if key in low:
            return [tpl.format(domain=domain)]
    return []


def merge_contacts(
    *contact_lists: list[dict[str, Any]],
    dynamic_infra: set[str] | None = None,
) -> list[dict[str, Any]]:
    by_email: dict[str, dict[str, Any]] = {}
    by_identity: dict[tuple[str, str, str], dict[str, Any]] = {}

    for lst in contact_lists:
        for raw in lst:
            c = dict(raw)
            if is_privacy_contact(c):
                c["kind"] = "proxy"
                c["confidence"] = min(c.get("confidence", 20), 20)

            role = c.get("role")
            email = c.get("email")

            if email:
                key = email.strip().lower()
                if c.get("kind") != "proxy":
                    new_kind, new_conf = classify_and_score_email(
                        key,
                        str(c.get("kind") or "direct"),
                        str(c.get("source") or "scan"),
                        int(c.get("confidence", 50)),
                        dynamic_infra=dynamic_infra,
                    )
                    c["kind"] = new_kind
                    c["confidence"] = new_conf

                existing = by_email.get(key)
                if not existing:
                    if role:
                        c["roles"] = [role]
                    by_email[key] = c
                else:
                    if c.get("confidence", 0) > existing.get("confidence", 0):
                        prev_roles = existing.get("roles", [])
                        existing.update(c)
                        existing["roles"] = sorted(
                            set(prev_roles + ([role] if role else []))
                        )
                    elif role:
                        existing.setdefault("roles", [])
                        if role not in existing["roles"]:
                            existing["roles"].append(role)
            else:
                id_key = (
                    (c.get("name") or "").strip().lower(),
                    (c.get("org") or "").strip().lower(),
                    (c.get("phone") or "").strip().lower(),
                )
                if not any(id_key):
                    continue
                existing = by_identity.get(id_key)
                if not existing:
                    c["roles"] = [role] if role else []
                    by_identity[id_key] = c
                elif role and role not in existing["roles"]:
                    existing["roles"].append(role)

    merged = list(by_email.values()) + list(by_identity.values())
    merged.sort(key=lambda x: x.get("confidence", 0), reverse=True)
    return merged


def build_all_emails(
    domain: str,
    current_contacts: list[dict[str, Any]],
    historical_contacts: list[dict[str, Any]],
    l1: dict[str, Any],
    l2: dict[str, Any],
    dynamic_infra: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    verified: list[dict[str, Any]] = []
    infra: list[dict[str, Any]] = []
    suggested: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(email: str | None, category: str, label: str, source: str, confidence: int) -> None:
        if not email:
            return
        clean = email.strip().lower()
        if clean in seen or "@" not in clean:
            return

        final_cat, final_conf = classify_and_score_email(
            clean, category, source, confidence, dynamic_infra=dynamic_infra
        )
        seen.add(clean)
        item = {
            "email": clean,
            "category": final_cat,
            "label": label,
            "source": source,
            "confidence": final_conf,
        }
        if final_cat == "suggested":
            suggested.append(item)
        elif final_cat in ("direct", "historical"):
            verified.append(item)
        else:
            infra.append(item)

    for c in current_contacts:
        cat = "proxy" if c.get("kind") == "proxy" else str(c.get("kind") or "direct")
        add(c.get("email"), cat, c.get("name") or cat, c.get("source", "scan"), c.get("confidence", 50))

    for c in historical_contacts:
        add(c.get("email"), "historical", c.get("name") or "Archive", c.get("source", "wayback"), c.get("confidence", 40))

    soa = (l2.get("soa_rname") or "").strip().lower()
    if "@" in soa:
        _, _, soa_domain = soa.partition("@")
        if not is_infra_domain(soa_domain, dynamic_infra):
            add(soa, "dns", "DNS SOA admin", "dns_soa", 35)

    reg = l1.get("registrar") or {}
    if reg.get("abuse_email"):
        add(
            reg["abuse_email"],
            "registrar",
            f"Registrar: {reg.get('name') or 'Unknown'}",
            "rdap_registrar",
            30,
        )

    if l2.get("has_mail"):
        for prefix in ("info", "hello", "contact", "admin", "sales"):
            add(f"{prefix}@{domain}", "suggested", "MX active (guessed)", "mx_suggestion", 25)

    verified.sort(key=lambda e: (-e["confidence"], 0 if e["category"] == "direct" else 1))
    infra.sort(key=lambda e: (-e["confidence"], e["category"]))
    return verified, infra, suggested


async def scan_domain(raw_domain: str) -> dict[str, Any]:
    domain = clean_domain(raw_domain)

    l1, l2, l3, l4 = await asyncio.gather(
        run_layer1(domain),
        run_layer2(domain),
        run_layer3(domain),
        run_layer4(domain),
    )

    dynamic_infra = extract_infra_domains(l1, l2, domain)

    sub_data = {
        "contacts": [],
        "phones": [],
        "socials": [],
        "legal_entities": [],
        "tax_ids": [],
        "live_subdomains": [],
    }
    if l3.get("subdomains") and not l4.get("live"):
        sub_data = await probe_subdomains(l3["subdomains"], max_checks=5)

    legal_entities = dedupe_strings_ci(
        list(l4.get("legal_entities", [])) + list(sub_data.get("legal_entities", [])),
        limit=6,
    )

    l5 = await run_layer5(domain, legal_entities=legal_entities)
    linkedin_profiles = l5.get("linkedin_profiles", [])
    linkedin_companies = l5.get("linkedin_companies", [])
    foreign_emails = l5.get("foreign_emails", [])
    mentions = [
        m for m in l5.get("mentions", [])
        if "google.com/goto" not in str(m.get("url") or "").lower()
    ]

    l1_norm_contacts = _normalize_layer_contacts(l1.get("contacts", []), dynamic_infra)
    l2_norm_contacts = _normalize_layer_contacts(l2.get("contacts", []), dynamic_infra)
    l1_details = {**l1, "contacts": l1_norm_contacts}
    l2_details = {**l2, "contacts": l2_norm_contacts}

    all_contacts = merge_contacts(
        l1_norm_contacts,
        l2_norm_contacts,
        l4.get("contacts", []),
        l5.get("contacts", []),
        sub_data["contacts"],
        dynamic_infra=dynamic_infra,
    )

    current_contacts = [
        c for c in all_contacts if not str(c.get("source", "")).startswith("wayback_")
    ]
    historical_contacts = [
        c for c in all_contacts if str(c.get("source", "")).startswith("wayback_")
    ]

    proxy_phones = {
        c["phone"] for c in current_contacts
        if c.get("phone") and c.get("kind") == "proxy"
    }
    l1_phones = [
        c["phone"] for c in l1.get("contacts", [])
        if c.get("phone")
        and c.get("kind") != "proxy"
        and c["phone"] not in proxy_phones
    ]
    phones = dedupe_phones(list(l4.get("phones", [])) + list(sub_data["phones"]) + l1_phones)
    socials = dedupe_socials(list(l4.get("socials", [])) + list(sub_data["socials"]))

    tax_ids = dedupe_strings_ci(
        list(l4.get("tax_ids", [])) + list(sub_data.get("tax_ids", [])),
        limit=6,
    )
    pages_scanned = list(dict.fromkeys(l4.get("pages_scanned", [])))
    analytics_ids = sorted(set(l4.get("analytics_ids", [])))

    direct_count = sum(1 for c in current_contacts if c.get("kind") == "direct")
    proxy_count = sum(1 for c in current_contacts if c.get("kind") == "proxy")
    is_parked = bool(l1.get("is_parked", False) or l4.get("is_parked", False))

    registrar = l1.get("registrar") or {}
    contact_urls = sorted(set(
        l1.get("contact_urls", [])
        + get_registrar_urls(registrar.get("name"), domain)
    ))
    all_emails, infra_emails, suggested_emails = build_all_emails(
        domain, current_contacts, historical_contacts, l1, l2, dynamic_infra=dynamic_infra
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "domain": domain,
        "summary": {
            "available": l1.get("available"),
            "is_parked": is_parked,
            "parking_provider": l1.get("parking_provider"),
            "is_redacted": l1.get("is_redacted", False) or proxy_count > 0,
            "live_site": l4.get("live", False),
            "has_mail": l2.get("has_mail", False),
            "mail_provider": l2.get("mail_provider"),
            "contacts_total": len(current_contacts),
            "historical_total": len(historical_contacts),
            "direct_contacts": direct_count,
            "proxy_contacts": proxy_count,
            "all_emails_count": len(all_emails),
            "verified_emails_count": len(all_emails),
            "infra_emails_count": len(infra_emails),
            "suggested_emails_count": len(suggested_emails),
            "phones_count": len(phones),
            "socials_count": len(socials),
            "linkedin_count": len(linkedin_profiles),
            "linkedin_companies_count": len(linkedin_companies),
            "mentions_count": len(mentions),
            "legal_entities_count": len(legal_entities),
            "tax_ids_count": len(tax_ids),
            "pages_scanned_count": len(pages_scanned),
            "contact_urls": contact_urls,
            "subdomains_count": len(l3.get("subdomains", [])),
            "live_subdomains": sub_data["live_subdomains"],
            "wayback_snapshots": l4.get("wayback_snapshots", 0),
        },
        "all_emails": all_emails,
        "infra_emails": infra_emails,
        "suggested_emails": suggested_emails,
        "linkedin_profiles": linkedin_profiles,
        "linkedin_companies": linkedin_companies,
        "foreign_emails": foreign_emails,
        "mentions": mentions,
        "legal_entities": legal_entities,
        "tax_ids": tax_ids,
        "pages_scanned": pages_scanned,
        "analytics_ids": analytics_ids,
        "registrar_contact": {
            "name": registrar.get("name"),
            "email": registrar.get("abuse_email"),
            "phone": registrar.get("abuse_phone"),
            "urls": contact_urls,
        },
        "contacts": current_contacts,
        "historical_contacts": historical_contacts,
        "phones": phones,
        "socials": socials,
        "details": {
            "rdap_whois": l1_details,
            "dns": l2_details,
            "ssl_ct": l3,
            "web_wayback": l4,
            "serper_search": l5,
        },
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "yogastudio.com"
    print(json.dumps(asyncio.run(scan_domain(target)), ensure_ascii=False, indent=2))