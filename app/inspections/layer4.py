import asyncio
from datetime import datetime, timezone
import json
import re
import sys
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
import httpx

PROXY_KEYWORDS = (
    "privacyprotect",
    "whoisguard",
    "privacyguardian",
    "contactprivacy",
    "withheldforprivacy",
    "domainsbyproxy",
    "proxy",
    "redacted",
    "gdpr",
    "anonym",
)

ABUSE_PREFIXES = (
    "abuse@",
    "hostmaster@",
    "postmaster@",
    "noreply@",
    "no-reply@",
    "donotreply@",
    "support@",
)

IGNORE_EMAIL_DOMAINS = (
    "sentry.io",
    "wixpress.com",
    "example.com",
    "domain.com",
    "cloudflare.com",
    "w3.org",
    "schema.org",
    "googleapis.com",
    "godaddy.com",
    "secureserver.net",
)

PARKING_HTML_MARKERS = (
    "cashparking",
    "sedoparking",
    "parkingcrew",
    "domain is for sale",
    "buy this domain",
    "holding page",
    "parked domain",
    "under construction",
    "coming soon",
    "this domain is registered",
    "customer of",
)

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
# Только явная обфускация: name [at] domain [dot] com
OBFUSCATED_EMAIL_RE = re.compile(
    r"\b([a-zA-Z0-9._%+\-]+)\s*(?:\[at\]|\(at\))\s*([a-zA-Z0-9.\-]+)\s*(?:\[dot\]|\(dot\))\s*([a-zA-Z]{2,})\b",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s\-()]?)?(?:\(?\d{2,4}\)?[\s\-]?)?\d{3}[\s\-]?\d{3}[\s\-]?\d{2,4}")
ANALYTICS_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,10}|ca-pub-\d{10,20})\b")

# Поиск юрлиц (ЕС, США, Великобритания, Словакия/Чехия/Польша/Германия)
LEGAL_ENTITY_RE = re.compile(
    r"\b([A-ZÀ-Ž][A-Za-zÀ-ž0-9&.'’\-]*(?:\s+[A-Za-zÀ-ž0-9&.'’\-]+){0,3}\s+"
    r"(?:s\.?\s*r\.?\s*o\.?|a\.?\s*s\.?|spol\.\s*s\s*r\.?\s*o\.?|"
    r"GmbH|UG|AG|Ltd\.?|Limited|LLC|L\.L\.C\.|Inc\.?|Corp\.?|Corporation|"
    r"B\.V\.|S\.A\.|S\.R\.L\.|Sp\.\s*z\s*o\.?\s*o\.?|AB|Oy|ApS|Pte\.\s*Ltd\.?))",
)

LEGAL_NOISE_WORDS = (
    "cookies", "nastavenia", "fakturačné", "zatvorené", "prevádzkovateľ",
    "údajov", "z. z.", "ochrana", "spracúvanie", "podmienky",
)

TAX_ID_RE = re.compile(
    r"\b((?:IČO|ICO|DIČ|DIC|IČ\s*DPH|VAT(?:\s*ID|\s*No\.?)?|USt-IdNr\.?|NIP|CRN)\s*[:#]?\s*[A-Z]{0,2}\s*\d[\d\s\-]{5,14}\d)\b",
    re.IGNORECASE,
)

CONTACT_KEYWORDS = (
    "contact",
    "kontakt",
    "about",
    "o-nas",
    "team",
    "impressum",
    "imprint",
    "privacy",
    "gdpr",
    "legal",
    "terms",
    "obchodne",
    "podmienky",
    "policy",
    "company",
)

FALLBACK_LEGAL_PATHS = (
    "/contact",
    "/about",
    "/privacy",
    "/privacy-policy",
    "/terms",
    "/imprint",
    "/impressum",
    "/kontakt",
    "/o-nas",
    "/gdpr",
    "/obchodne-podmienky",
)

WAYBACK_SKIP_KEYWORDS = ("specials", "cart", "login", "checkout", "product", "wp-json", "feed")
MESSENGER_DOMAINS = (
    "wa.me/",
    "api.whatsapp.com/",
    "t.me/",
    "viber://",
    "linkedin.com/",
    "facebook.com/",
    "instagram.com/",
    "github.com/",
    "x.com/",
    "twitter.com/",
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
PRIORITY_SUB_PREFIXES = ("contact.", "about.", "shop.", "app.", "blog.", "portal.", "support.", "docs.", "old.")

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,sk;q=0.8,ru;q=0.7",
}
SCAN_TIMEOUT = httpx.Timeout(connect=2.5, read=4.0, write=2.5, pool=2.5)


def clean_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def normalize_social(url: str) -> str | None:
    clean = url.strip().split("?", 1)[0].split("#", 1)[0].rstrip("/")
    low = clean.lower()
    if any(skip in low for skip in SOCIAL_SKIP_PARTS):
        return None
    return low


def wayback_score(timestamp: str) -> int:
    try:
        year = int(timestamp[:4])
        age = datetime.now(timezone.utc).year - year
    except ValueError:
        return 40
    if age <= 2:
        return 76
    if age <= 5:
        return 60
    if age <= 10:
        return 40
    return 20


def classify_email(email: str, default_score: int) -> tuple[str, int]:
    low = email.strip().lower().rstrip(".,;:")
    if "@" not in low:
        return "ignore", 0
    domain_part = low.split("@", 1)[1]
    if any(d in domain_part for d in IGNORE_EMAIL_DOMAINS):
        return "ignore", 0
    if low.startswith(ABUSE_PREFIXES):
        return "abuse", 10
    if any(kw in low for kw in PROXY_KEYWORDS):
        return "proxy", min(default_score, 45)
    return "direct", default_score


def add_contact(
    bucket: dict[str, dict[str, Any]],
    email: str,
    source: str,
    base_score: int,
) -> None:
    email_clean = email.strip().lower().rstrip(".,;:")
    kind, score = classify_email(email_clean, base_score)
    if kind in ("ignore", "abuse"):
        return
    existing = bucket.get(email_clean)
    if not existing or score > existing["confidence"]:
        bucket[email_clean] = {
            "role": "web_extract",
            "email": email_clean,
            "kind": kind,
            "source": source,
            "confidence": score,
        }


def extract_phones(soup: BeautifulSoup, text: str) -> list[str]:
    phones: set[str] = set()

    for a in soup.select('a[href^="tel:"]'):
        raw = a.get("href", "").replace("tel:", "").split("?")[0].strip()
        digits = re.sub(r"\D", "", raw)
        if 8 <= len(digits) <= 15:
            phones.add(raw)

    for match in PHONE_RE.findall(text):
        m = re.sub(r"\s+", " ", match.strip())
        if not m.startswith(("+", "00")):
            continue
        digits = re.sub(r"\D", "", m)
        if 9 <= len(digits) <= 15:
            phones.add(m)

    return sorted(phones)[:8]


def extract_legal_info(
    text: str,
    legal_entities: set[str],
    tax_ids: set[str],
) -> None:
    for m in LEGAL_ENTITY_RE.findall(text):
        cleaned = re.sub(r"\s+", " ", m).strip(" ,;:-–—|•")
        low = cleaned.lower()
        if any(nw in low for nw in LEGAL_NOISE_WORDS):
            continue
        if 4 <= len(cleaned) <= 60 and len(cleaned.split()) <= 5:
            legal_entities.add(cleaned)

    for m in TAX_ID_RE.findall(text):
        cleaned = re.sub(r"\s+", " ", m).strip(" ,;:-")
        if 6 <= len(cleaned) <= 35:
            tax_ids.add(cleaned)


def collapse_legal_entities(entities: set[str], limit: int = 6) -> list[str]:
    sorted_entities = sorted(entities, key=len)
    clean_entities: list[str] = []
    for e in sorted_entities:
        if not any(existing.lower() in e.lower() for existing in clean_entities):
            clean_entities.append(e)
    return clean_entities[:limit]


def parse_html(
    html: str,
    source: str,
    bucket: dict[str, dict[str, Any]],
    score: int,
    socials: set[str],
    analytics_ids: set[str],
    phones: set[str],
    legal_entities: set[str] | None = None,
    tax_ids: set[str] | None = None,
    base_url: str | None = None,
) -> tuple[str | None, list[str]]:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip()[:120] if soup.title and soup.title.string else None

    for aid in ANALYTICS_RE.findall(html):
        analytics_ids.add(aid)

    for a in soup.select('a[href^="mailto:"]'):
        href = a.get("href", "").replace("mailto:", "").split("?")[0]
        add_contact(bucket, href, source=source, base_score=score)

    text = soup.get_text(" ", strip=True)
    for email in set(EMAIL_RE.findall(text)):
        add_contact(bucket, email, source=source, base_score=max(score - 5, 15))

    for local, host, tld in OBFUSCATED_EMAIL_RE.findall(text):
        add_contact(bucket, f"{local}@{host}.{tld}", source=source, base_score=max(score - 10, 15))

    for ph in extract_phones(soup, text):
        phones.add(ph)

    if legal_entities is not None and tax_ids is not None:
        extract_legal_info(text, legal_entities, tax_ids)

    base_host = urlparse(base_url).netloc.lower().removeprefix("www.") if base_url else None
    contact_links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        low = href.lower()
        if any(s in low for s in MESSENGER_DOMAINS):
            norm = normalize_social(href)
            if norm:
                socials.add(norm)
        elif any(k in low for k in CONTACT_KEYWORDS) and not low.startswith(("mailto:", "tel:", "javascript:", "#")):
            if base_url:
                abs_url = urljoin(base_url, href)
                link_host = urlparse(abs_url).netloc.lower().removeprefix("www.")
                if base_host and link_host and link_host != base_host:
                    continue
                contact_links.append(abs_url)
            else:
                contact_links.append(href)

    def link_rank(u: str) -> int:
        ul = u.lower()
        if any(k in ul for k in ("contact", "kontakt", "imprint", "impressum")):
            return 0
        if any(k in ul for k in ("privacy", "gdpr", "terms", "obchodne", "podmienky", "legal")):
            return 1
        return 2

    deduped = sorted(dict.fromkeys(contact_links), key=link_rank)
    return title, deduped[:6]


def pick_best_wayback_snapshots(entries: list[list[str]], max_snapshots: int = 2) -> list[tuple[str, str]]:
    filtered = [r for r in entries if not any(k in r[1].lower() for k in WAYBACK_SKIP_KEYWORDS)]
    candidates = filtered or entries
    candidates_sorted = sorted(candidates, key=lambda r: r[0], reverse=True)

    chosen: list[tuple[str, str]] = []
    seen_paths: set[str] = set()

    for row in candidates_sorted:
        path = urlparse(row[1]).path.rstrip("/").lower() or "/"
        if path in seen_paths:
            continue
        if any(k in row[1].lower() for k in CONTACT_KEYWORDS):
            chosen.append((row[0], row[1]))
            seen_paths.add(path)
            if len(chosen) >= max_snapshots:
                return chosen

    for row in candidates_sorted:
        path = urlparse(row[1]).path.rstrip("/").lower() or "/"
        if path in seen_paths:
            continue
        chosen.append((row[0], row[1]))
        seen_paths.add(path)
        if len(chosen) >= max_snapshots:
            break

    return chosen


async def _get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    timeout: httpx.Timeout = SCAN_TIMEOUT,
    retries: int = 0,
) -> tuple[httpx.Response | None, str | None]:
    last_err: str | None = None
    for attempt in range(retries + 1):
        try:
            resp = await client.get(url, timeout=timeout)
            if resp.status_code in (429, 502, 503, 504) and attempt < retries:
                await asyncio.sleep(0.5)
                continue
            return resp, None
        except Exception as exc:
            last_err = type(exc).__name__
            if attempt < retries:
                await asyncio.sleep(0.5)
                continue
    return None, last_err


async def probe_subdomains(
    subdomains: list[str],
    max_checks: int = 5,
    timeout: float = 3.0,
) -> dict[str, Any]:
    if not subdomains:
        return {"contacts": [], "phones": [], "socials": [], "live_subdomains": []}

    def rank(sub: str) -> int:
        return 0 if sub.startswith(PRIORITY_SUB_PREFIXES) else 1

    targets = sorted(subdomains, key=rank)[:max_checks]
    bucket: dict[str, dict[str, Any]] = {}
    socials: set[str] = set()
    analytics_ids: set[str] = set()
    phones: set[str] = set()
    legal_entities: set[str] = set()
    tax_ids: set[str] = set()
    live_subs: list[str] = []

    sub_timeout = httpx.Timeout(connect=2.0, read=timeout, write=2.0, pool=2.0)

    async def check_one(client: httpx.AsyncClient, sub: str) -> None:
        for scheme in ("https", "http"):
            try:
                r = await client.get(f"{scheme}://{sub}", timeout=sub_timeout)
                if r.status_code < 400 and len(r.text) > 100:
                    live_subs.append(f"{scheme}://{sub}")
                    parse_html(
                        r.text,
                        f"subdomain:{sub}",
                        bucket,
                        82,
                        socials,
                        analytics_ids,
                        phones,
                        legal_entities=legal_entities,
                        tax_ids=tax_ids,
                        base_url=str(r.url),
                    )
                    break
            except Exception:
                continue

    async with httpx.AsyncClient(
        follow_redirects=True,
        headers=BROWSER_HEADERS,
        http2=False,
        verify=False,
    ) as client:
        await asyncio.gather(*(check_one(client, s) for s in targets))

    return {
        "contacts": sorted(bucket.values(), key=lambda x: x["confidence"], reverse=True),
        "phones": sorted(phones)[:8],
        "socials": sorted(socials)[:10],
        "legal_entities": collapse_legal_entities(legal_entities, limit=5),
        "tax_ids": sorted(tax_ids)[:5],
        "live_subdomains": live_subs,
    }


async def run_layer4(domain: str, timeout: float = 4.5) -> dict[str, Any]:
    domain = clean_domain(domain)
    bucket: dict[str, dict[str, Any]] = {}
    socials: set[str] = set()
    analytics_ids: set[str] = set()
    phones: set[str] = set()
    legal_entities: set[str] = set()
    tax_ids: set[str] = set()
    pages_scanned: list[str] = []
    scanned_norm: set[str] = set()

    out: dict[str, Any] = {
        "domain": domain,
        "live": False,
        "is_parked": False,
        "final_url": None,
        "title": None,
        "wayback_snapshots": 0,
        "wayback_used": None,
        "phones": [],
        "socials": [],
        "legal_entities": [],
        "tax_ids": [],
        "pages_scanned": [],
        "analytics_ids": [],
        "contacts": [],
        "errors": [],
    }

    live_timeout = httpx.Timeout(connect=2.5, read=timeout, write=2.5, pool=2.5)
    page_timeout = httpx.Timeout(connect=2.0, read=3.0, write=2.0, pool=2.0)
    wb_timeout = httpx.Timeout(connect=2.5, read=4.0, write=2.5, pool=2.5)

    async with httpx.AsyncClient(
        follow_redirects=True,
        headers=BROWSER_HEADERS,
        timeout=live_timeout,
        http2=False,
        verify=False,
    ) as client:
        for scheme in ("https", "http"):
            try:
                r = await client.get(f"{scheme}://{domain}", timeout=live_timeout)
                if r.status_code < 400 and len(r.text) > 100:
                    soup_check = BeautifulSoup(r.text, "html.parser")
                    title_str = soup_check.title.string.strip()[:120] if soup_check.title and soup_check.title.string else ""
                    visible_text = soup_check.get_text(" ", strip=True)
                    html_low = r.text.lower()
                    title_low = title_str.lower()

                    is_parking_stub = (
                        any(m in title_low for m in PARKING_HTML_MARKERS)
                        or (len(visible_text) < 400 and any(m in html_low for m in PARKING_HTML_MARKERS))
                        or (not title_str and len(visible_text) < 80)
                    )
                    if is_parking_stub:
                        out["live"] = False
                        out["is_parked"] = True
                        out["final_url"] = str(r.url)
                        out["title"] = title_str or None
                        out["errors"].append("parking_or_holding_stub")
                        break

                    base_url = str(r.url)
                    out["live"] = True
                    out["final_url"] = base_url
                    pages_scanned.append(base_url)
                    scanned_norm.add(base_url.rstrip("/"))

                    title, links = parse_html(
                        r.text,
                        "live_site",
                        bucket,
                        92,
                        socials,
                        analytics_ids,
                        phones,
                        legal_entities=legal_entities,
                        tax_ids=tax_ids,
                        base_url=base_url,
                    )
                    out["title"] = title

                    seen_urls = {base_url.rstrip("/")} | {u.rstrip("/") for u in links}
                    for path in FALLBACK_LEGAL_PATHS:
                        if len(links) >= 6:
                            break
                        candidate = urljoin(base_url, path)
                        if candidate.rstrip("/") not in seen_urls:
                            links.append(candidate)
                            seen_urls.add(candidate.rstrip("/"))

                    async def fetch_subpage(sub_url: str) -> None:
                        try:
                            sr = await client.get(sub_url, timeout=page_timeout)
                            if sr.status_code < 400 and len(sr.text) > 100:
                                final_sub = str(sr.url)
                                norm_sub = final_sub.rstrip("/")
                                if norm_sub in scanned_norm:
                                    return
                                scanned_norm.add(norm_sub)
                                pages_scanned.append(final_sub)
                                parse_html(
                                    sr.text,
                                    "live_contact_page",
                                    bucket,
                                    95,
                                    socials,
                                    analytics_ids,
                                    phones,
                                    legal_entities=legal_entities,
                                    tax_ids=tax_ids,
                                    base_url=final_sub,
                                )
                        except Exception:
                            pass

                    if links:
                        await asyncio.gather(*(fetch_subpage(u) for u in links[:6]))
                    break
            except Exception as exc:
                out["errors"].append(f"live_{scheme}_{type(exc).__name__}")

        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx?url={domain}/*"
            "&output=json&fl=timestamp,original,statuscode"
            "&filter=statuscode:200&filter=mimetype:text/html"
            "&collapse=digest&limit=-40"
        )
        r, err = await _get_with_retry(client, cdx_url, timeout=wb_timeout, retries=0)
        if r is None:
            out["errors"].append(f"wayback_{err or 'request_failed'}")
        elif r.status_code != 200:
            out["errors"].append(f"wayback_http_{r.status_code}")
        else:
            try:
                rows = r.json()
                if isinstance(rows, list) and len(rows) > 1:
                    entries = rows[1:]
                    out["wayback_snapshots"] = len(entries)

                    snaps = pick_best_wayback_snapshots(entries, max_snapshots=2)
                    out["wayback_used"] = [{"timestamp": ts, "url": u} for ts, u in snaps]

                    async def fetch_wayback(ts: str, orig_url: str) -> None:
                        arch_r, arch_err = await _get_with_retry(
                            client,
                            f"https://web.archive.org/web/{ts}id_/{orig_url}",
                            timeout=wb_timeout,
                            retries=0,
                        )
                        if arch_r is not None and arch_r.status_code == 200:
                            parse_html(
                                arch_r.text,
                                f"wayback_{ts[:4]}",
                                bucket,
                                wayback_score(ts),
                                socials,
                                analytics_ids,
                                phones,
                                legal_entities=legal_entities,
                                tax_ids=tax_ids,
                            )
                        elif arch_err:
                            out["errors"].append(f"wayback_fetch_{arch_err}")

                    await asyncio.gather(*(fetch_wayback(ts, u) for ts, u in snaps))
            except Exception as exc:
                out["errors"].append(f"wayback_parse_{type(exc).__name__}")

    out["phones"] = sorted(phones)[:8]
    out["socials"] = sorted(socials)[:10]
    out["legal_entities"] = collapse_legal_entities(legal_entities, limit=6)
    out["tax_ids"] = sorted(tax_ids)[:6]
    out["pages_scanned"] = list(dict.fromkeys(pages_scanned))
    out["analytics_ids"] = sorted(analytics_ids)[:10]
    out["contacts"] = sorted(bucket.values(), key=lambda x: x["confidence"], reverse=True)
    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "nextcrm.com"
    print(json.dumps(asyncio.run(run_layer4(target)), ensure_ascii=False, indent=2))