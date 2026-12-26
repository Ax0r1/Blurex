"""Blurex geo-fence: serve only the owner's country, unmask VPN/proxy.

The owner enables the fence with an allowed-country list (e.g. ``AE``)
and supplies an updatable IP database feed (CSV or JSON rows of
``network,country,asn,org,kind`` where kind is one of residential /
mobile / datacenter / hosting / vpn / proxy). Blurex ships no geo
database and invents none: with the fence on and an IP whose country
is unknown, the request fails closed with a plain 404.

A foreign IP gets a realistic 404 that never reveals a geo-fence.
An in-country IP that is really a VPN/proxy exit faking the location
is scored from independent signals — feed kind (vpn/proxy), known
datacenter/VPN operator names in the feed's org field, browser
timezone inconsistent with the IP country, language inconsistent
with both, spoofed forwarding headers, and the same device
fingerprint appearing from several countries in a short window.
Blocking needs a high confidence score, so a genuine in-country
visitor (any browser, any language, expat locale, travelling
timezone alone) is never blocked by one weak signal.

Honest limit: VPN detection is not 100%. A genuine residential
proxy exit inside the allowed country, used with a matching
timezone and language, is the hardest case and may pass; the fence
raises the cost and catches datacenter/VPN exits and careless
fakes, it does not prove physical location.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Country -> (IANA timezones, common primary languages). Only used as
# weak corroborating signals, never as a sole reason to block.
COUNTRY_LOCALE: dict[str, tuple[set[str], set[str]]] = {
    "AE": ({"Asia/Dubai"}, {"ar", "en", "ur", "hi", "ml", "tl", "bn"}),
    "SA": ({"Asia/Riyadh"}, {"ar", "en", "ur"}),
    "QA": ({"Asia/Qatar"}, {"ar", "en", "ur", "hi"}),
    "KW": ({"Asia/Kuwait"}, {"ar", "en"}),
    "OM": ({"Asia/Muscat"}, {"ar", "en", "ur"}),
    "BH": ({"Asia/Bahrain"}, {"ar", "en", "ur"}),
    "EG": ({"Africa/Cairo"}, {"ar", "en"}),
    "GB": ({"Europe/London"}, {"en"}),
    "US": ({"America/New_York", "America/Chicago", "America/Denver",
            "America/Los_Angeles", "America/Phoenix", "Pacific/Honolulu",
            "America/Anchorage"}, {"en", "es"}),
    "DE": ({"Europe/Berlin"}, {"de", "en"}),
    "FR": ({"Europe/Paris"}, {"fr", "en"}),
    "IN": ({"Asia/Kolkata", "Asia/Calcutta"}, {"hi", "en", "ur", "bn",
                                                 "ta", "te", "ml"}),
    "PK": ({"Asia/Karachi"}, {"ur", "en", "pa", "ps", "sd"}),
}
TZ_TO_COUNTRY = {tz: cc for cc, (tzs, _) in COUNTRY_LOCALE.items()
                 for tz in tzs}

# Operator names that mean "this IP is a datacenter/VPN exit, not a
# home connection" when they appear in the feed's org field.
VPN_ORG_HINTS = ("nordvpn", "expressvpn", "surfshark", "mullvad",
                 "proton vpn", "protonvpn", "cyberghost", "private internet",
                 "ipvanish", "windscribe", "tunnelbear", "hotspot shield",
                 "purevpn", "vyprvpn", "astrill", "vpn", "proxy")
DATACENTER_ORG_HINTS = ("amazon", "aws", "google cloud", "microsoft azure",
                        "azure", "digitalocean", "ovh", "hetzner", "linode",
                        "vultr", "oracle cloud", "alibaba cloud", "tencent",
                        "cloudflare", "fastly", "akamai", "hosting",
                        "datacenter", "data center", "colo", "vps",
                        "dedicated server", "m247", "datacamp", "leaseweb",
                        "choopa", "quadranet", "psychz", "cogent")

BLOCK_THRESHOLD = 70


@dataclass
class GeoRecord:
    network: Any
    country: str
    asn: str = ""
    org: str = ""
    kind: str = ""          # residential|mobile|datacenter|hosting|vpn|proxy


class GeoDB:
    """Owner-supplied, updatable IP -> country/kind database.

    CSV with header ``network,country,asn,org,kind`` or a JSON list of
    objects with those keys. Longest-prefix match wins. Reload by
    constructing a new GeoDB (the operator updates the feed file).
    """

    def __init__(self, records: list[GeoRecord] | None = None) -> None:
        self.records = records or []

    @classmethod
    def load(cls, path: str | Path) -> "GeoDB":
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        if len(text) > 50_000_000:
            raise ValueError("geo database file too large")
        rows: list[dict[str, Any]] = []
        if text.lstrip().startswith("["):
            rows = json.loads(text)
        else:
            rows = list(csv.DictReader(text.splitlines()))
        records = []
        for row in rows:
            try:
                net = ipaddress.ip_network(
                    str(row.get("network", "")).strip(), strict=False)
            except ValueError:
                continue
            records.append(GeoRecord(
                net, str(row.get("country", "")).strip().upper()[:2],
                str(row.get("asn", "")).strip(),
                str(row.get("org", "")).strip(),
                str(row.get("kind", "")).strip().lower()))
        return cls(records)

    def lookup(self, ip: str) -> GeoRecord | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best: GeoRecord | None = None
        for rec in self.records:
            if addr.version == rec.network.version and addr in rec.network:
                if best is None or rec.network.prefixlen > best.network.prefixlen:
                    best = rec
        return best


@dataclass
class GeoVerdict:
    action: str             # allow | notfound
    reason: str = ""        # foreign | unknown-country | vpn-proxy
    country: str = ""
    confidence: int = 0     # VPN/proxy confidence 0-100
    signals: list[str] = field(default_factory=list)


def detect_install_locale() -> dict[str, str]:
    """Where this server thinks it is: timezone + suggested country.

    The owner confirms the country; Blurex never silently fences a
    site based on a guessed location.
    """
    tz = os.environ.get("TZ", "")
    if not tz:
        try:
            link = os.readlink("/etc/localtime")
            tz = link.split("zoneinfo/")[-1] if "zoneinfo/" in link else ""
        except OSError:
            tz = ""
    return {"timezone": tz, "suggested_country": TZ_TO_COUNTRY.get(tz, "")}


class GeoFence:
    """Country fence + VPN/proxy unmasking, high-confidence blocking."""

    def __init__(self, allowed_countries: Any = None,
                 geo_db: GeoDB | None = None,
                 block_vpn: bool = True,
                 threshold: int = BLOCK_THRESHOLD,
                 owner_ips: Any = None) -> None:
        self.allowed = {str(c).strip().upper()[:2]
                        for c in (allowed_countries or []) if str(c).strip()}
        self.db = geo_db or GeoDB()
        self.block_vpn = block_vpn
        self.threshold = threshold
        self.owner_networks = []
        for entry in owner_ips or []:
            try:
                self.owner_networks.append(
                    ipaddress.ip_network(str(entry).strip(), strict=False))
            except ValueError:
                continue
        # fingerprint -> [(country, timestamp)] for impossible travel
        self._seen: dict[str, list[tuple[str, float]]] = {}
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.allowed)

    def _is_owner(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.owner_networks)

    def check(self, ip: str, headers: dict[str, str],
              fingerprint_id: str = "",
              spoofed_forwarding: bool = False) -> GeoVerdict:
        if not self.enabled or self._is_owner(ip):
            return GeoVerdict("allow")
        lower = {k.lower(): v for k, v in headers.items()}
        rec = self.db.lookup(ip)
        if rec is None or not rec.country:
            # Fence on, country unknown: fail closed.
            return GeoVerdict("notfound", "unknown-country")
        if rec.country not in self.allowed:
            return GeoVerdict("notfound", "foreign", rec.country)
        if not self.block_vpn:
            return GeoVerdict("allow", country=rec.country)
        score, signals = self._vpn_score(rec, lower, fingerprint_id,
                                         spoofed_forwarding)
        if score >= self.threshold:
            return GeoVerdict("notfound", "vpn-proxy", rec.country,
                              score, signals)
        return GeoVerdict("allow", country=rec.country,
                          confidence=score, signals=signals)

    def _vpn_score(self, rec: GeoRecord, headers: dict[str, str],
                   fingerprint_id: str,
                   spoofed_forwarding: bool) -> tuple[int, list[str]]:
        score, signals = 0, []
        org = rec.org.lower()
        # Feed kind and operator name describe the same fact; take the
        # stronger, never both, so one hosting record cannot block a
        # possibly-legit corporate egress on its own.
        kind_score = {"vpn": 80, "proxy": 80,
                      "datacenter": 55, "hosting": 55}.get(rec.kind, 0)
        if kind_score:
            signals.append(f"feed-kind:{rec.kind}")
        org_score = 0
        if any(h in org for h in VPN_ORG_HINTS):
            org_score = 60
            signals.append("vpn-operator")
        elif any(h in org for h in DATACENTER_ORG_HINTS):
            org_score = 45
            signals.append("datacenter-operator")
        score += max(kind_score, org_score)
        # Browser timezone (sent by the site's own JS beacon header or
        # a CDN header) inconsistent with the IP country.
        tz = (headers.get("x-blurex-timezone") or
              headers.get("x-timezone") or "").strip()
        expected_tz, expected_lang = COUNTRY_LOCALE.get(
            rec.country, (set(), set()))
        tz_mismatch = bool(tz and expected_tz and tz not in expected_tz)
        if tz_mismatch:
            score += 25
            signals.append("timezone-mismatch")
        # Language alone proves nothing (expats, tourists, multilingual
        # countries); it only corroborates a timezone mismatch.
        lang = headers.get("accept-language", "").split(",")[0] \
            .split("-")[0].strip().lower()
        if tz_mismatch and lang and expected_lang and \
                lang not in expected_lang:
            score += 15
            signals.append("language-mismatch")
        if spoofed_forwarding:
            score += 20
            signals.append("spoofed-forwarding-headers")
        # Same device fingerprint in several countries within an hour:
        # classic rotating-exit behaviour.
        if fingerprint_id:
            now = time.time()
            with self._lock:
                hist = [(c, t) for c, t in self._seen.get(fingerprint_id, [])
                        if now - t < 3600]
                hist.append((rec.country, now))
                self._seen[fingerprint_id] = hist[-20:]
                countries = {c for c, _ in hist}
            if len(countries) >= 3:
                score += 40
                signals.append("impossible-travel")
        return min(score, 100), signals


# Realistic 404: indistinguishable from a missing page on a plain
# server. No Blurex name, no geo-fence hint, no reason leaked.
NOT_FOUND_BODY = (
    b"<!DOCTYPE html>\n<html>\n<head><title>404 Not Found</title></head>\n"
    b"<body>\n<center><h1>404 Not Found</h1></center>\n"
    b"<hr><center>nginx</center>\n</body>\n</html>\n")
