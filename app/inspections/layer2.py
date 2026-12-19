import asyncio
import json
import re
import sys
from typing import Any
import dns.asyncresolver

GENERIC_SOA_HOSTS = (
    "cloudflare.com",
    "awsdns",
    "googledomains.com",
    "registrar-servers.com",
    "domaincontrol.com",
    "vercel-dns.com",
    "netlify.com",
    "digitalocean.com",
    "cashparking.com",
    "jomax.net",
    "secureserver.net",
)

VERIFY_PROVIDERS = {
    "google-site-verification": "Google Search Console",
    "MS=": "Microsoft 365",
    "yandex-verification": "Yandex",
    "facebook-domain-verification": "Meta",
    "stripe-verification": "Stripe",
    "atlassian-domain-verification": "Atlassian",
    "zoho-verification": "Zoho",
    "apple-domain-verification": "Apple",
}

SPF_SERVICE_MAP = {
    "sendgrid.net": "SendGrid",
    "mailgun.org": "Mailgun",
    "amazonses.com": "Amazon SES",
    "postmarkapp.com": "Postmark",
    "mcsv.net": "Mailchimp",
    "hubspotemail.net": "HubSpot",
    "sendinblue.com": "Brevo",
    "brevo.com": "Brevo",
    "klaviyo.com": "Klaviyo",
    "shops.shopify.com": "Shopify",
    "zendesk.com": "Zendesk",
    "spf.protection.outlook.com": "Microsoft 365",
    "_spf.google.com": "Google Workspace",
    "zoho.com": "Zoho",
}

ABUSE_PREFIXES = ("abuse@", "hostmaster@", "postmaster@", "noreply@", "no-reply@", "root@")


def clean_domain(raw: str) -> str:
    d = re.sub(r"^https?://", "", raw.strip().lower()).split("/")[0]
    return d.removeprefix("www.").strip(".")


def detect_mail_provider(mx_hosts: list[str]) -> str | None:
    joined = " ".join(mx_hosts).lower()
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "outlook.com" in joined or "protection.outlook" in joined:
        return "Microsoft 365"
    if "protonmail" in joined or "proton.ch" in joined:
        return "Proton Mail"
    if "zoho" in joined:
        return "Zoho Mail"
    if "yandex" in joined:
        return "Yandex Mail"
    if "mx.cloudflare.net" in joined:
        return "Cloudflare Email Routing"
    return "Custom / Hosting" if mx_hosts else None


async def run_layer2(domain: str, timeout: float = 3.5) -> dict[str, Any]:
    domain = clean_domain(domain)
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout

    async def query(qname: str, rtype: str) -> list[Any]:
        try:
            return list(await resolver.resolve(qname, rtype))
        except Exception:
            return []

    a_ans, ns_ans, mx_ans, soa_ans, txt_ans, dmarc_ans = await asyncio.gather(
        query(domain, "A"),
        query(domain, "NS"),
        query(domain, "MX"),
        query(domain, "SOA"),
        query(domain, "TXT"),
        query(f"_dmarc.{domain}", "TXT"),
    )

    ip_addresses = sorted({str(r.address) for r in a_ans})
    nameservers = sorted({str(r.target).rstrip(".").lower() for r in ns_ans})
    mx_records = sorted({
        host
        for r in mx_ans
        if (host := str(r.exchange).rstrip(".").lower())
    })

    contacts: list[dict[str, Any]] = []
    seen_emails: set[str] = set()

    def add_email(email: str, source: str, confidence: int = 35) -> None:
        e = email.strip().lower().rstrip(".,;:")
        if "@" not in e or e in seen_emails or e.startswith(ABUSE_PREFIXES):
            return
        seen_emails.add(e)
        contacts.append({
            "role": "dns_admin",
            "email": e,
            "kind": "dns",
            "source": source,
            "confidence": confidence,
        })

    soa_rname = None
    for r in soa_ans:
        rname = str(r.rname).rstrip(".").lower()
        soa_rname = rname
        if "." in rname and not any(g in rname for g in GENERIC_SOA_HOSTS):
            local, host = rname.split(".", 1)
            add_email(f"{local}@{host}", source="dns_soa", confidence=35)

    spf_record = None
    spf_includes: list[str] = []
    verified_services: list[str] = []
    for r in txt_ans:
        txt = b"".join(r.strings).decode("utf-8", errors="ignore").strip()
        if txt.lower().startswith("v=spf1"):
            spf_record = txt
            for inc in re.findall(r"include:([^\s]+)", txt, flags=re.IGNORECASE):
                inc_low = inc.lower()
                if inc_low not in spf_includes:
                    spf_includes.append(inc_low)
                for pat, service in SPF_SERVICE_MAP.items():
                    if pat in inc_low and service not in verified_services:
                        verified_services.append(service)
        for prefix, service in VERIFY_PROVIDERS.items():
            if prefix in txt and service not in verified_services:
                verified_services.append(service)

    dmarc_record = None
    dmarc_policy = None
    for r in dmarc_ans:
        txt = b"".join(r.strings).decode("utf-8", errors="ignore").strip()
        if txt.lower().startswith("v=dmarc1"):
            dmarc_record = txt
            pm = re.search(r"\bp=([a-z]+)", txt, flags=re.IGNORECASE)
            if pm:
                dmarc_policy = pm.group(1).lower()
            for match in re.findall(r"mailto:([^\s;,]+)", txt, flags=re.IGNORECASE):
                add_email(match, source="dns_dmarc", confidence=25)

    return {
        "domain": domain,
        "ip_addresses": ip_addresses,
        "nameservers": nameservers,
        "mx": mx_records,
        "has_mail": bool(mx_records),
        "mail_provider": detect_mail_provider(mx_records),
        "soa_rname": soa_rname,
        "spf": spf_record,
        "spf_includes": spf_includes,
        "dmarc": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "verified_services": verified_services,
        "contacts": contacts,
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "yogastudio.com"
    print(json.dumps(asyncio.run(run_layer2(target)), ensure_ascii=False, indent=2))