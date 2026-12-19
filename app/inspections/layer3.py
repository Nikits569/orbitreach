import asyncio
import json
import re
import sys
from typing import Any
import httpx

NOISE_SUBDOMAINS = (
    "autodiscover.",
    "cpanel.",
    "webdisk.",
    "webmail.",
    "whm.",
    "cpcalendars.",
    "cpcontacts.",
    "_acme-challenge.",
)


def clean_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def _collect_subdomains(names: list[str], domain: str, target: set[str]) -> None:
    for raw in names:
        for line in str(raw).splitlines():
            name = line.strip().lower().removeprefix("*.")
            if not name.endswith(domain) or name == domain:
                continue
            if name.startswith(NOISE_SUBDOMAINS):
                continue
            target.add(name)


async def _fetch_certspotter(client: httpx.AsyncClient, domain: str) -> tuple[list[dict[str, Any]], str | None]:
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer"
    try:
        r = await client.get(url, timeout=4.0)
        if r.status_code != 200:
            return [], f"certspotter_http_{r.status_code}"
        data = r.json()
        return (data if isinstance(data, list) else []), None
    except Exception as exc:
        return [], f"certspotter_{type(exc).__name__}"


async def _fetch_crtsh(client: httpx.AsyncClient, domain: str) -> tuple[list[dict[str, Any]], str | None]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json&exclude=expired"
    try:
        r = await client.get(url, timeout=5.0)
        if r.status_code != 200:
            return [], f"crtsh_http_{r.status_code}"
        data = r.json()
        return (data if isinstance(data, list) else []), None
    except Exception as exc:
        return [], f"crtsh_{type(exc).__name__}"


async def run_layer3(domain: str) -> dict[str, Any]:
    domain = clean_domain(domain)
    out: dict[str, Any] = {
        "domain": domain,
        "certs_found": 0,
        "subdomains": [],
        "issuers": [],
        "earliest_cert": None,
        "latest_cert": None,
        "sources_checked": ["certspotter", "crtsh"],
        "errors": [],
    }

    headers = {"User-Agent": "Mozilla/5.0 (compatible; DomainKnockBot/1.0)"}
    subdomains: set[str] = set()
    issuers: set[str] = set()
    dates: list[str] = []

    async with httpx.AsyncClient(follow_redirects=True, headers=headers) as client:
        (cs_rows, cs_err), (crt_rows, crt_err) = await asyncio.gather(
            _fetch_certspotter(client, domain),
            _fetch_crtsh(client, domain),
        )

    if cs_err:
        out["errors"].append(cs_err)
    elif cs_rows:
        out["certs_found"] += len(cs_rows)
        for row in cs_rows:
            _collect_subdomains(row.get("dns_names", []), domain, subdomains)
            issuer_name = row.get("issuer", {}).get("name", "")
            if issuer_name:
                m = re.search(r"O=([^,]+)", issuer_name)
                issuers.add((m.group(1) if m else issuer_name).strip())
            nb = row.get("not_before")
            if isinstance(nb, str) and nb:
                dates.append(nb[:10])

    if crt_err:
        out["errors"].append(crt_err)
    elif crt_rows:
        out["certs_found"] += len(crt_rows)
        for row in crt_rows:
            _collect_subdomains([row.get("name_value", "")], domain, subdomains)
            issuer = str(row.get("issuer_name", ""))
            m = re.search(r"O=([^,]+)", issuer)
            if m:
                issuers.add(m.group(1).strip())
            nb = row.get("not_before")
            if isinstance(nb, str) and nb:
                dates.append(nb[:10])

    out["subdomains"] = sorted(subdomains)[:30]
    out["issuers"] = sorted(issuers)[:10]
    if dates:
        dates.sort()
        out["earliest_cert"] = dates[0]
        out["latest_cert"] = dates[-1]

    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "nextcrm.com"
    print(json.dumps(asyncio.run(run_layer3(target)), ensure_ascii=False, indent=2))