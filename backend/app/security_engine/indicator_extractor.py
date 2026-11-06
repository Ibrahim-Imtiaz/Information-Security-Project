import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,128}\.[a-zA-Z]{2,24}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"']{3,512}")


@dataclass
class ExtractedIndicators:
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    failed_attempts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ips": self.ips,
            "domains": self.domains,
            "urls": self.urls,
            "hashes": self.hashes,
            "emails": self.emails,
            "usernames": self.usernames,
            "hostnames": self.hostnames,
            "failed_attempts": self.failed_attempts,
        }


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            ordered.append(cleaned)
    return ordered


def extract_indicators(normalized_payload: dict[str, Any]) -> ExtractedIndicators:
    """
    B. Indicator Extractor: Deterministically extracts and normalizes IOCs from
    structured alert indicators and bounded text fields.
    """
    raw_ind = normalized_payload.get("indicators") or {}
    text_blob = f"{normalized_payload.get('title', '')} {normalized_payload.get('description', '')}"[:4096]

    ips: list[str] = []
    for key in ("source_ip", "destination_ip"):
        val = raw_ind.get(key)
        if isinstance(val, str) and val.strip():
            ips.append(val.strip())
    ips.extend(_IPV4_RE.findall(text_blob))

    urls: list[str] = []
    if isinstance(raw_ind.get("url"), str) and raw_ind["url"].strip():
        urls.append(raw_ind["url"].strip())
    urls.extend(_URL_RE.findall(text_blob))

    emails: list[str] = []
    if isinstance(raw_ind.get("sender_email"), str) and raw_ind["sender_email"].strip():
        emails.append(raw_ind["sender_email"].strip().lower())
    emails.extend(e.lower() for e in _EMAIL_RE.findall(text_blob))

    domains: list[str] = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname:
            domains.append(parsed.hostname.lower())
    for email in emails:
        if "@" in email:
            domains.append(email.split("@", 1)[1].lower())

    hashes: list[str] = []
    if isinstance(raw_ind.get("file_hash"), str) and raw_ind["file_hash"].strip():
        hashes.append(raw_ind["file_hash"].strip().lower())
    hashes.extend(h.lower() for h in _SHA256_RE.findall(text_blob))

    usernames: list[str] = []
    if isinstance(raw_ind.get("username"), str) and raw_ind["username"].strip():
        usernames.append(raw_ind["username"].strip())

    hostnames: list[str] = []
    if isinstance(raw_ind.get("hostname"), str) and raw_ind["hostname"].strip():
        hostnames.append(raw_ind["hostname"].strip().lower())

    failed_attempts = int(raw_ind.get("failed_attempts") or 0)

    return ExtractedIndicators(
        ips=_dedupe(ips),
        domains=_dedupe(domains),
        urls=_dedupe(urls),
        hashes=_dedupe(hashes),
        emails=_dedupe(emails),
        usernames=_dedupe(usernames),
        hostnames=_dedupe(hostnames),
        failed_attempts=failed_attempts,
    )
