"""Fix 1 (identity headers, guard side) and fix 7 (BanStore lifecycle).

Core rule: header-supplied identifiers are attacker-controlled and must
never create an identity or a ban against the person they name. Only
explicitly verified ids passed by trusted code count. BanStore must
stay bounded, actually remove expired state, validate persisted data,
and audit its lifecycle.
"""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blurex.guard import (Ban, BanStore, Identity, fingerprint,
                          resolve_verified_identities)

ATTACKER_IP = "198.51.100.66"
VICTIM_IP = "203.0.113.77"


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def events(store, name=None):
    found = store.audit_events()
    if name is not None:
        found = [e for e in found if e["event"] == name]
    return found


class IdentityHeaderTests(unittest.TestCase):
    def test_spoofed_fingerprint_header_ignored(self):
        for headers in (
                {"x-blurex-fingerprint": "victim-device"},
                {"X-Blurex-Fingerprint": "victim-device"},
                {"x-blurex-fingerprint": "victim-device",
                 "sec-ch-ua-platform": '"Windows"',
                 "user-agent": "Mozilla/5.0"},
                {"cookie": "device=victim-device"}):
            self.assertEqual(fingerprint(headers), "")
        self.assertEqual(fingerprint(None), "")
        self.assertEqual(fingerprint({}), "")

    def test_spoofed_account_and_session_headers_ignored(self):
        headers = {"x-blurex-account": "victim-account",
                   "x-blurex-session": "victim-session",
                   "x-blurex-fingerprint": "victim-device",
                   "cookie": "session=victim-session"}
        self.assertEqual(fingerprint(headers), "")
        identities = resolve_verified_identities(headers, ip=ATTACKER_IP)
        # Only the network-peer IP identity exists; no account, session
        # or fingerprint identity is minted from headers.
        self.assertEqual([i.kind for i in identities], ["ip"])
        self.assertEqual(identities[0].provenance, "network-peer")
        self.assertLess(identities[0].confidence, 0.8)

    def test_verified_device_id_is_the_only_fingerprint_source(self):
        headers = {"x-blurex-fingerprint": "spoofed",
                   "x-blurex-account": "spoofed",
                   "sec-ch-ua-platform": '"Linux"'}
        verified = fingerprint(headers, verified_device_id="device-1")
        self.assertTrue(verified)
        # Headers cannot change, weaken or rotate the verified hash.
        self.assertEqual(verified, fingerprint({}, verified_device_id="device-1"))
        self.assertEqual(
            verified,
            fingerprint({"x-blurex-fingerprint": "other"},
                        verified_device_id="device-1"))
        self.assertNotEqual(
            verified, fingerprint({}, verified_device_id="device-2"))
        # Empty / oversized / non-string ids produce no fingerprint
        # rather than a truncated, collision-prone one.
        self.assertEqual(fingerprint({}, verified_device_id=""), "")
        self.assertEqual(fingerprint({}, verified_device_id="   "), "")
        self.assertEqual(fingerprint({}, verified_device_id="x" * 513), "")
        self.assertEqual(fingerprint({}, verified_device_id=None), "")

    def test_identity_provenance_confidence_and_domain_separation(self):
        identities = resolve_verified_identities(
            {"x-blurex-account": "spoofed"}, ip=VICTIM_IP,
            verified_account_id="same-raw", verified_session_id="same-raw",
            verified_device_id="same-raw", provenance="authenticated")
        by_kind = {i.kind: i for i in identities}
        self.assertEqual(set(by_kind),
                         {"ip", "fingerprint", "account", "session"})
        for kind in ("fingerprint", "account", "session"):
            self.assertEqual(by_kind[kind].provenance, "authenticated")
            self.assertEqual(by_kind[kind].confidence, 1.0)
            self.assertTrue(by_kind[kind].is_verified)
        # Same raw string, different kinds: hashes must not collide.
        hashes = {by_kind[k].value_hash
                  for k in ("fingerprint", "account", "session")}
        self.assertEqual(len(hashes), 3)
        self.assertEqual(by_kind["fingerprint"].value_hash,
                         fingerprint({}, verified_device_id="same-raw"))
        unverified = Identity(kind="account", value_hash="abc",
                              provenance="client-header", confidence=0.0)
        self.assertFalse(unverified.is_verified)
        with self.assertRaises(ValueError):
            Identity(kind="account", confidence=1.5)
        with self.assertRaises(ValueError):
            Identity(kind="mac-address")

    def test_impersonation_cannot_ban_victim_account_or_device(self):
        store = BanStore()
        headers = {"x-blurex-account": "victim-account",
                   "x-blurex-fingerprint": "victim-device",
                   "x-blurex-session": "victim-session"}
        # Guard-side contract: spoofed headers yield no strong identity,
        # so the offence can only strike/ban the attacker's own IP.
        fp = fingerprint(headers)
        ban = store.record_offence(ATTACKER_IP, fp, "", reason="jailbreak",
                                   instant=True)
        self.assertIsNotNone(ban)
        self.assertEqual(ban.scope, "ip")
        self.assertEqual((ban.fingerprint, ban.account, ban.session),
                         ("", "", ""))
        # The real victim, verified, from their own IP: not banned.
        self.assertIsNone(store.is_banned(
            VICTIM_IP, fingerprint({}, verified_device_id="victim-device"),
            "victim-account", session="victim-session"))
        self.assertIsNone(store.is_banned(VICTIM_IP, account="victim-account"))

    def test_unverified_strong_identity_is_dropped_not_banned(self):
        store = BanStore()
        ban = store.record_offence(
            ATTACKER_IP, "victim-device", "victim-account",
            reason="jailbreak", instant=True,
            provenance="client-header", confidence=0.0)
        self.assertIsNotNone(ban)
        self.assertEqual(ban.scope, "ip")
        self.assertEqual((ban.fingerprint, ban.account), ("", ""))
        self.assertIsNone(store.is_banned(VICTIM_IP, "victim-device"))
        self.assertIsNone(store.is_banned(VICTIM_IP, account="victim-account"))
        # Low confidence alone also downgrades to IP-only.
        store2 = BanStore()
        ban2 = store2.record_offence(ATTACKER_IP, account="victim-account",
                                     instant=True, provenance="verified",
                                     confidence=0.5)
        self.assertEqual(ban2.scope, "ip")
        self.assertIsNone(store2.is_banned(VICTIM_IP,
                                           account="victim-account"))

    def test_verified_only_ban_enforcement(self):
        store = BanStore()
        fp = fingerprint({}, verified_device_id="attacker-device")
        ban = store.record_offence(ATTACKER_IP, fp, reason="jailbreak",
                                   instant=True)
        self.assertEqual((ban.scope, ban.provenance, ban.confidence),
                         ("fingerprint", "verified", 1.0))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, fp))
        self.assertIsNone(store.is_banned(VICTIM_IP, "someone-else"))
        # Even if an unverified strong ban somehow enters the store, it
        # is never enforced.
        store.bans["account:victim-account"] = Ban(
            ip=ATTACKER_IP, account="victim-account", scope="account",
            provenance="legacy-unverified", confidence=0.0)
        self.assertIsNone(store.is_banned(VICTIM_IP,
                                          account="victim-account"))

    def test_session_account_ip_fingerprint_separation(self):
        clock = FakeClock()
        store = BanStore(clock=clock)
        store.record_offence("198.51.100.1", "fp-a", instant=True)
        store.record_offence("198.51.100.2", account="acct-a", instant=True)
        store.record_offence("198.51.100.3", session="sess-a", instant=True)
        store.record_offence("198.51.100.4", instant=True)
        # Each ban matches only its own kind of identity.
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-a"))
        self.assertIsNone(store.is_banned("198.51.100.1"))
        self.assertIsNone(store.is_banned(VICTIM_IP, account="fp-a"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, account="acct-a"))
        self.assertIsNone(store.is_banned("198.51.100.2"))
        self.assertIsNone(store.is_banned(VICTIM_IP, session="acct-a"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, session="sess-a"))
        self.assertIsNone(store.is_banned("198.51.100.3"))
        self.assertIsNone(store.is_banned(VICTIM_IP, account="sess-a"))
        self.assertIsNotNone(store.is_banned("198.51.100.4"))
        self.assertIsNone(store.is_banned(VICTIM_IP))
        # Session/IP bans are temporary; verified fp/account are not.
        by_scope = {b["scope"]: b for b in store.list_bans()}
        self.assertTrue(by_scope["fingerprint"]["permanent"])
        self.assertTrue(by_scope["account"]["permanent"])
        self.assertFalse(by_scope["session"]["permanent"])
        self.assertFalse(by_scope["ip"]["permanent"])
        clock.advance(3601)
        self.assertIsNone(store.is_banned(VICTIM_IP, session="sess-a"))
        self.assertIsNone(store.is_banned("198.51.100.4"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-a"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, account="acct-a"))

    def test_owner_never_banned(self):
        store = BanStore(owner_ips={VICTIM_IP})
        self.assertIsNone(store.record_offence(
            VICTIM_IP, "fp-owner", "owner-account", instant=True))
        self.assertEqual(store.list_bans(), [])
        # An account ban created elsewhere still cannot lock the owner
        # out from an owner IP.
        store.record_offence(ATTACKER_IP, account="owner-account",
                             instant=True)
        self.assertIsNone(store.is_banned(VICTIM_IP,
                                          account="owner-account"))
        self.assertIsNotNone(store.is_banned("203.0.113.9",
                                             account="owner-account"))

    def test_invalid_ip_and_oversized_identity_never_ban(self):
        store = BanStore()
        self.assertIsNone(store.record_offence("not-an-ip", instant=True))
        self.assertIsNone(store.record_offence("", instant=True))
        self.assertEqual(store.list_bans(), [])
        ban = store.record_offence(ATTACKER_IP, "x" * 300, instant=True)
        self.assertEqual(ban.scope, "ip")  # dropped, not truncated
        self.assertEqual(ban.fingerprint, "")


class BanLifecycleTests(unittest.TestCase):
    def test_expired_ban_cleanup_actually_removes_on_lookup(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            store = BanStore(path, clock=clock)
            store.record_offence(ATTACKER_IP, instant=True)
            self.assertIsNotNone(store.is_banned(ATTACKER_IP))
            clock.advance(3601)
            self.assertIsNone(store.is_banned(ATTACKER_IP))
            self.assertEqual(store.bans, {})
            self.assertEqual(store.list_bans(), [])
            self.assertEqual(len(events(store, "ban_expired")), 1)
            # Removal is persisted: a restart cannot resurrect it.
            self.assertEqual(json.loads(path.read_text()), [])
            self.assertIsNone(BanStore(path, clock=clock)
                              .is_banned(ATTACKER_IP))

    def test_expired_cleanup_on_record_and_list(self):
        clock = FakeClock()
        store = BanStore(clock=clock)
        store.record_offence(ATTACKER_IP, instant=True)
        clock.advance(3601)
        store.record_offence(VICTIM_IP, reason="sqli")  # record cleans up
        self.assertEqual([b["ip"] for b in store.list_bans()], [])
        self.assertEqual(len(events(store, "ban_expired")), 1)
        store.record_offence(ATTACKER_IP, instant=True)
        clock.advance(3601)
        self.assertEqual(store.list_bans(), [])  # list cleans up
        self.assertEqual(store.bans, {})
        self.assertEqual(len(events(store, "ban_expired")), 2)
        self.assertEqual(store.cleanup_expired(),
                         {"bans": 0, "strikes": 0})

    def test_active_ban_preserved(self):
        clock = FakeClock()
        store = BanStore(clock=clock)
        store.record_offence(ATTACKER_IP, "fp-keep", instant=True)
        store.record_offence(VICTIM_IP, instant=True)
        clock.advance(3599)
        self.assertEqual(store.cleanup_expired()["bans"], 0)
        self.assertIsNotNone(store.is_banned("203.0.113.1", "fp-keep"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP))
        self.assertEqual(len(store.list_bans()), 2)
        self.assertEqual(events(store, "ban_expired"), [])

    def test_strike_expiration_and_sliding_window(self):
        clock = FakeClock()
        store = BanStore(strike_limit=3, strike_ttl_seconds=600,
                         clock=clock)
        self.assertIsNone(store.record_offence(ATTACKER_IP, reason="sqli"))
        clock.advance(500)
        self.assertIsNone(store.record_offence(ATTACKER_IP, reason="sqli"))
        self.assertEqual(store.strike_count(ATTACKER_IP), 2)
        clock.advance(500)  # sliding window: still alive from 2nd strike
        self.assertEqual(store.strike_count(ATTACKER_IP), 2)
        clock.advance(101)  # now past last_seen + ttl
        self.assertEqual(store.strike_count(ATTACKER_IP), 0)
        self.assertEqual(len(events(store, "strike_expired")), 1)
        # Count restarted: two more offences do not ban, the third does.
        self.assertIsNone(store.record_offence(ATTACKER_IP, reason="sqli"))
        self.assertIsNone(store.record_offence(ATTACKER_IP, reason="sqli"))
        self.assertIsNotNone(store.record_offence(ATTACKER_IP,
                                                  reason="sqli"))

    def test_max_capacity_bans_evicts_temporary_first(self):
        clock = FakeClock()
        store = BanStore(max_bans=3, clock=clock)
        store.record_offence("198.51.100.1", "fp-perm-1", instant=True)
        store.record_offence("198.51.100.2", "fp-perm-2", instant=True)
        store.record_offence("198.51.100.3", instant=True)  # temporary
        clock.advance(10)
        store.record_offence("198.51.100.4", instant=True)  # evicts temp
        self.assertEqual(len(store.list_bans()), 3)
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-perm-1"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-perm-2"))
        self.assertIsNone(store.is_banned("198.51.100.3"))
        self.assertIsNotNone(store.is_banned("198.51.100.4"))
        removed = events(store, "ban_removed")
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0]["reason"], "capacity_eviction")
        self.assertEqual(removed[0]["scope"], "ip")

    def test_full_of_permanent_bans_refusal_policy(self):
        clock = FakeClock()
        store = BanStore(max_bans=2, strike_limit=1, clock=clock)
        store.record_offence("198.51.100.1", "fp-old", instant=True)
        clock.advance(10)
        store.record_offence("198.51.100.2", "fp-new", instant=True)
        # Non-instant ban refused; permanent bans untouched.
        self.assertIsNone(store.record_offence("198.51.100.3", "fp-third",
                                               reason="sqli"))
        # Instant IP-only (temporary) ban also refused.
        self.assertIsNone(store.record_offence("198.51.100.4",
                                               instant=True))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-old"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-new"))
        self.assertEqual(len(events(store, "ban_refused_capacity")), 2)
        # Instant permanent ban displaces the OLDEST permanent ban.
        clock.advance(10)
        ban = store.record_offence("198.51.100.5", "fp-third",
                                   instant=True)
        self.assertIsNotNone(ban)
        self.assertEqual(len(store.list_bans()), 2)
        self.assertIsNone(store.is_banned(VICTIM_IP, "fp-old"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-new"))
        self.assertIsNotNone(store.is_banned(VICTIM_IP, "fp-third"))

    def test_max_capacity_strikes(self):
        clock = FakeClock()
        store = BanStore(strike_limit=100, max_strikes=3, clock=clock)
        store.record_offence("198.51.100.1", reason="sqli")
        store.record_offence("198.51.100.1", reason="sqli")  # count 2
        clock.advance(1)
        store.record_offence("198.51.100.2", reason="sqli")
        clock.advance(1)
        store.record_offence("198.51.100.3", reason="sqli")
        clock.advance(1)
        store.record_offence("198.51.100.4", reason="sqli")  # evicts one
        self.assertEqual(len(store._strikes), 3)
        # Lowest count / oldest activity evicted; count-2 record kept.
        self.assertEqual(store.strike_count("198.51.100.1"), 2)
        self.assertEqual(store.strike_count("198.51.100.2"), 0)
        self.assertEqual(store.strike_count("198.51.100.3"), 1)
        self.assertEqual(store.strike_count("198.51.100.4"), 1)
        self.assertEqual(len(events(store, "strike_evicted")), 1)

    def test_high_volume_creation_bounded(self):
        clock = FakeClock()
        store = BanStore(strike_limit=100000, max_bans=50,
                         max_strikes=50, max_audit_events=100, clock=clock)
        for i in range(5000):
            ip = f"198.51.{i // 256}.{i % 256}"
            store.record_offence(ip, reason="flood")
            store.record_offence(ip, instant=True)
        self.assertLessEqual(len(store.bans), 50)
        self.assertLessEqual(len(store._strikes), 50)
        self.assertLessEqual(len(store.audit_events()), 100)
        self.assertLessEqual(len(store.list_bans()), 50)

    def test_audit_deque_bounded_and_unban_admin_override(self):
        clock = FakeClock()
        store = BanStore(strike_limit=3, max_audit_events=5, clock=clock)
        store.record_offence(ATTACKER_IP, reason="sqli")
        store.record_offence(ATTACKER_IP, reason="sqli")
        store.record_offence(ATTACKER_IP, reason="sqli")
        self.assertIsNotNone(store.is_banned(ATTACKER_IP))
        self.assertEqual(store.unban(ip=ATTACKER_IP), 1)
        self.assertIsNone(store.is_banned(ATTACKER_IP))
        self.assertEqual(store.strike_count(ATTACKER_IP), 0)
        override = events(store, "admin_override")
        self.assertEqual(len(override), 1)
        self.assertEqual(override[0]["removed_bans"], 1)
        self.assertGreaterEqual(override[0]["removed_strikes"], 1)
        for i in range(20):
            store.unban(ip=f"198.51.100.{i}")
        self.assertLessEqual(len(store.audit_events()), 5)
        self.assertEqual(store.audit_events()[-1]["event"],
                         "admin_override")

    def test_concurrent_cleanup_and_updates(self):
        clock = FakeClock()
        store = BanStore(strike_limit=100000, max_bans=100,
                         max_strikes=100, clock=clock)
        errors = []
        barrier = threading.Barrier(10)

        def record_distinct(worker):
            try:
                barrier.wait(timeout=10)
                for i in range(250):
                    n = worker * 250 + i
                    store.record_offence(f"198.51.{n // 256}.{n % 256}",
                                         instant=True)
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        def record_same():
            try:
                barrier.wait(timeout=10)
                for _ in range(100):
                    store.record_offence(VICTIM_IP, reason="sqli")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def churn():
            try:
                barrier.wait(timeout=10)
                for i in range(250):
                    store.is_banned(f"198.51.0.{i % 256}")
                    store.list_bans()
                    store.cleanup_expired()
                    store.audit_events()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = ([threading.Thread(target=record_distinct, args=(w,))
                    for w in range(6)]
                   + [threading.Thread(target=record_same)
                      for _ in range(2)]
                   + [threading.Thread(target=churn) for _ in range(2)])
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertLessEqual(len(store.bans), 100)
        self.assertLessEqual(len(store._strikes), 100)
        # Same-identity strikes are counted exactly once per offence
        # (the record may be capacity-evicted by the flood, but if it
        # survived its count is exact, never torn).
        self.assertIn(store.strike_count(VICTIM_IP), (0, 200))

    def test_concurrent_same_identity_strike_count_exact(self):
        store = BanStore(strike_limit=100000, max_strikes=10)
        errors = []

        def worker():
            try:
                for _ in range(100):
                    store.record_offence(ATTACKER_IP, reason="sqli")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(store.strike_count(ATTACKER_IP), 800)

    def test_corrupted_persistence_loads_empty_and_recovers(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            path.write_text("{not json!!", encoding="utf-8")
            store = BanStore(path, clock=clock)  # must not crash
            self.assertEqual(store.list_bans(), [])
            invalid = events(store, "store_load_invalid")
            self.assertEqual(len(invalid), 1)
            # Corrupt file left untouched until the next save.
            self.assertEqual(path.read_text(), "{not json!!")
            store.record_offence(ATTACKER_IP, instant=True)
            reloaded = BanStore(path, clock=clock)
            self.assertIsNotNone(reloaded.is_banned(ATTACKER_IP))
            # Top-level non-list is also invalid, not a crash.
            path.write_text(json.dumps({"ip": ATTACKER_IP}))
            store = BanStore(path, clock=clock)
            self.assertEqual(store.list_bans(), [])
            self.assertEqual(len(events(store, "store_load_invalid")), 1)

    def test_invalid_persisted_entries_skipped_valid_kept(self):
        clock = FakeClock()
        now = clock.now
        valid_ip = {"ip": "198.51.100.10", "scope": "ip",
                    "banned_at": now - 10, "permanent": False,
                    "expires_at": now + 1000, "strikes": 3,
                    "provenance": "network-peer", "confidence": 0.5}
        valid_account = {"ip": "198.51.100.11", "account": "acct-ok",
                         "scope": "account", "banned_at": now - 10,
                         "permanent": True, "expires_at": 0, "strikes": 1,
                         "provenance": "verified", "confidence": 1.0}
        legacy_account = {"ip": "198.51.100.12", "account": "victim-acct",
                          "scope": "account", "banned_at": now - 10,
                          "permanent": True, "expires_at": 0}
        legacy_ip = {"ip": "198.51.100.13", "scope": "ip",
                     "banned_at": now - 10, "permanent": True,
                     "expires_at": 0}
        expired = {"ip": "198.51.100.14", "scope": "ip",
                   "banned_at": now - 7200, "permanent": False,
                   "expires_at": now - 3600,
                   "provenance": "network-peer", "confidence": 0.5}
        invalid = [
            "not-a-dict",
            {"ip": "not-an-ip", "banned_at": now},
            {"ip": "198.51.100.20", "banned_at": "yesterday"},
            {"ip": "198.51.100.21", "banned_at": now, "strikes": True},
            {"ip": "198.51.100.22", "banned_at": now, "strikes": 0},
            {"ip": "198.51.100.23", "banned_at": now, "scope": "mac"},
            {"ip": "198.51.100.24", "banned_at": now, "scope": "account"},
            {"ip": "198.51.100.25", "banned_at": now,
             "expires_at": -5},
            {"ip": "198.51.100.26", "banned_at": now,
             "confidence": 7},
            {"ip": "198.51.100.27", "banned_at": now,
             "permanent": "yes"},
            {"ip": "198.51.100.28", "banned_at": now + 10 * 86400},
            dict(valid_ip),  # duplicate identity
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            path.write_text(json.dumps(
                [valid_ip, valid_account, legacy_account, legacy_ip,
                 expired] + invalid))
            store = BanStore(path, clock=clock)
            self.assertIsNotNone(store.is_banned("198.51.100.10"))
            self.assertIsNotNone(store.is_banned(VICTIM_IP,
                                                 account="acct-ok"))
            # Legacy strong ban dropped: victim is not blocked.
            self.assertIsNone(store.is_banned(VICTIM_IP,
                                              account="victim-acct"))
            # Legacy permanent IP ban capped to a short expiry.
            legacy = [b for b in store.list_bans()
                      if b["ip"] == "198.51.100.13"]
            self.assertEqual(len(legacy), 1)
            self.assertFalse(legacy[0]["permanent"])
            self.assertEqual(legacy[0]["expires_at"], now - 10 + 3600)
            self.assertEqual(legacy[0]["provenance"],
                             "legacy-unverified")
            self.assertEqual(legacy[0]["confidence"], 0.0)
            # Expired entry removed on load, invalid ones skipped,
            # valid ones kept: exactly 3 bans survive.
            self.assertEqual(len(store.list_bans()), 3)
            invalid_events = events(store, "store_load_invalid")
            self.assertEqual(len(invalid_events), 1)
            self.assertEqual(invalid_events[0]["skipped"],
                             len(invalid) + 1)  # + legacy account
            self.assertEqual(len(events(store, "ban_expired")), 1)
            clock.advance(3600)
            self.assertIsNone(store.is_banned("198.51.100.13"))

    def test_restart_recovery_preserves_provenance_and_expiry(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            store = BanStore(path, clock=clock)
            fp = fingerprint({}, verified_device_id="device-9")
            store.record_offence(ATTACKER_IP, fp, instant=True)
            store.record_offence(VICTIM_IP, instant=True)
            restarted = BanStore(path, clock=clock)
            self.assertIsNotNone(restarted.is_banned("203.0.113.1", fp))
            self.assertIsNotNone(restarted.is_banned(VICTIM_IP))
            by_scope = {b["scope"]: b for b in restarted.list_bans()}
            self.assertEqual(by_scope["fingerprint"]["provenance"],
                             "verified")
            self.assertEqual(by_scope["fingerprint"]["confidence"], 1.0)
            self.assertEqual(by_scope["ip"]["provenance"], "network-peer")
            clock.advance(3601)
            restarted2 = BanStore(path, clock=clock)
            self.assertIsNone(restarted2.is_banned(VICTIM_IP))
            self.assertIsNotNone(restarted2.is_banned("203.0.113.1", fp))
            self.assertEqual(len(restarted2.list_bans()), 1)

    def test_old_format_file_without_new_fields_loads(self):
        clock = FakeClock()
        old = [{"ip": ATTACKER_IP, "fingerprint": "", "account": "",
                "mac": "", "reason": "jailbreak", "strikes": 1,
                "banned_at": clock.now - 60, "permanent": False,
                "expires_at": clock.now + 3540, "scope": "ip",
                "issuer": "blurex-waf", "evidence": "jailbreak"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            path.write_text(json.dumps(old))
            store = BanStore(path, clock=clock)
            ban = store.is_banned(ATTACKER_IP)
            self.assertIsNotNone(ban)
            self.assertEqual(ban.provenance, "legacy-unverified")
            self.assertEqual(ban.confidence, 0.0)
            self.assertEqual(ban.session, "")


if __name__ == "__main__":
    unittest.main()
