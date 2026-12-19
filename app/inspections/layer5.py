import asyncio
import json
import os
import re
import sys
from typing import Any

from dotenv import load_dotenv
import httpx

load_dotenv()

SERPER_URL = "https://google.serper.dev/search"
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
IGNORE_DOMAINS = ("sentry.io", "wixpress.com", "example.com", "domain.com", "schema.org")
IGNORE_PREFIXES = ("noreply@", "no-reply@", "donotreply@", "abuse@", "postmaster@")


def _root_domain(host: str) -> str:
    h = host.strip().lower().removeprefix("www.")
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def _serper_search(
    client: httpx.AsyncClient,
    api_key: str,
    query: str,
    num: int = 8,
    label: str = "search",
    errors: list[str] | None = None,
) -> list[dict[str, Any]]:
    try:
        resp = await client.post(
            SERPER_URL,
            headers={
                "X-API-KEY": api_key,
                "Content-Type": "application/json",
            },
            json={"q": query, "num": num},
            timeout=httpx.Timeout(connect=2.5, read=5.0, write=2.5, pool=2.5),
        )
        if resp.status_code != 200:
            if errors is not None:
                errors.append(f"{label}: serper_http_{resp.status_code}: {resp.text[:120]}")
            return []
        data = resp.json()
        return data.get("organic", []) or []
    except Exception as exc:
        if errors is not None:
            errors.append(f"{label}: serper_{type(exc).__name__}")
        return []


async def run_layer5(
    domain: str,
    legal_entities: list[str] | None = None,
) -> dict[str, Any]:
    api_key = os.getenv("SERPER_API_KEY", "").strip()
    errors: list[str] = []
    out: dict[str, Any] = {
        "enabled": bool(api_key),
        "contacts": [],
        "foreign_emails": [],
        "linkedin_profiles": [],
        "linkedin_companies": [],
        "mentions": [],
        "errors": errors,
    }
    if not api_key:
        return out

    clean_domain = domain.strip().lower().removeprefix("www.")
    target_root = _root_domain(clean_domain)
    domain_root = clean_domain.split(".", 1)[0]
    clean_entities = [e.strip() for e in (legal_entities or []) if e.strip()]
    company = clean_entities[0] if clean_entities else None

    email_query = f"{clean_domain} email"
    li_people_query = f'site:linkedin.com/in "{clean_domain}"'
    li_company_query = f'site:linkedin.com/company "{clean_domain}"'

    async with httpx.AsyncClient() as client:
        email_results, li_people_results, li_company_results = await asyncio.gather(
            _serper_search(client, api_key, email_query, num=10, label="email", errors=errors),
            _serper_search(client, api_key, li_people_query, num=6, label="linkedin_in", errors=errors),
            _serper_search(client, api_key, li_company_query, num=4, label="linkedin_co", errors=errors),
        )

        # Fallback: если по домену в /in/ пусто, пробуем одно имя юрлица
        if not li_people_results and company and len(company.split()) >= 2:
            li_people_results = await _serper_search(
                client,
                api_key,
                f'site:linkedin.com/in "{company}"',
                num=4,
                label="linkedin_entity",
                errors=errors,
            )

    contacts_by_email: dict[str, dict[str, Any]] = {}
    foreign_emails: list[dict[str, str]] = []
    seen_foreign: set[str] = set()
    mentions: list[dict[str, Any]] = []
    seen_mention_urls: set[str] = set()

    for item in email_results:
        title = str(item.get("title") or "")
        snippet = str(item.get("snippet") or "")
        link = str(item.get("link") or "")
        blob = f"{title} {snippet}"

        found_emails = sorted(set(EMAIL_RE.findall(blob)))
        row_emails: list[str] = []
        has_foreign_email = False

        for raw_email in found_emails:
            em = raw_email.strip().lower().rstrip(".,;:")
            if "@" not in em:
                continue
            _, dom = em.split("@", 1)
            if any(d in dom for d in IGNORE_DOMAINS) or em.startswith(IGNORE_PREFIXES):
                continue

            if _root_domain(dom) == target_root:
                row_emails.append(em)
                if em not in contacts_by_email:
                    contacts_by_email[em] = {
                        "role": "search_mention",
                        "email": em,
                        "kind": "direct",
                        "source": "serper_search",
                        "source_url": link,
                        "confidence": 68,
                    }
            else:
                has_foreign_email = True
                if em not in seen_foreign:
                    seen_foreign.add(em)
                    foreign_emails.append({
                        "email": em,
                        "domain": dom,
                        "source_url": link,
                    })

        if (
            link
            and "google.com/goto" not in link.lower()
            and link not in seen_mention_urls
            and (clean_domain not in link.lower() or has_foreign_email)
        ):
            seen_mention_urls.add(link)
            mentions.append({
                "title": title[:120],
                "url": link,
                "snippet": snippet[:200],
                "emails": row_emails[:3],
            })

    linkedin_profiles: list[dict[str, str]] = []
    seen_li: set[str] = set()
    company_low = company.lower() if company else ""

    for item in li_people_results:
        link = str(item.get("link") or "")
        if "linkedin.com/in/" not in link.lower() or link in seen_li:
            continue

        title = str(item.get("title") or "")
        snippet = str(item.get("snippet") or "")
        blob_low = f"{title} {snippet} {link}".lower()
        matched_by_domain = clean_domain in blob_low or domain_root in blob_low
        matched_by_entity = bool(company_low and company_low in blob_low)
        if not (matched_by_domain or matched_by_entity):
            continue

        seen_li.add(link)
        linkedin_profiles.append({
            "name": title.split(" - ")[0].strip()[:80],
            "title": title[:140],
            "url": link,
            "snippet": snippet[:200],
            "match": "domain" if matched_by_domain else "entity",
        })

    linkedin_companies: list[dict[str, str]] = []
    seen_co: set[str] = set()
    for item in li_company_results:
        link = str(item.get("link") or "")
        if "linkedin.com/company/" not in link.lower() or link in seen_co:
            continue
        title = str(item.get("title") or "")
        snippet = str(item.get("snippet") or "")
        blob_low = f"{title} {snippet} {link}".lower()
        if clean_domain not in blob_low and domain_root not in blob_low:
            continue
        seen_co.add(link)
        linkedin_companies.append({
            "name": title.split(" - ")[0].strip()[:100],
            "title": title[:140],
            "url": link,
            "snippet": snippet[:200],
        })

    out["contacts"] = list(contacts_by_email.values())
    out["foreign_emails"] = foreign_emails[:10]
    out["linkedin_profiles"] = linkedin_profiles[:5]
    out["linkedin_companies"] = linkedin_companies[:3]
    out["mentions"] = mentions[:5]
    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "activeauto.sk"
    company = sys.argv[2] if len(sys.argv) > 2 else None
    print(json.dumps(asyncio.run(run_layer5(target, [company] if company else None)), ensure_ascii=False, indent=2))