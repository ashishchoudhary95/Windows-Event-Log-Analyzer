"""Tunable detection configuration.

Thresholds, keyword lists, and allow-lists live here rather than inside rules, so
an analyst can tune the tool to their environment without editing detection code.

A JSON file may override any field:

    python eventlog_analyzer.py -i log.xml --config my_tuning.json

Only the keys present in the file are overridden. Keys beginning with ``_`` are
treated as comments (JSON has none natively).

Every config is validated on load (types, ranges, ordering) and hashed, so a
report can state exactly which tuning produced it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

RULESET_VERSION = "5.0.0"
SCHEMA_VERSION = "1.1"


class ConfigurationError(Exception):
    """Raised for a malformed, invalid, or unreadable configuration file."""


# ---------------------------------------------------------------------------
# Windows logon types
#   2  Interactive        - typed at the console  (BENIGN password typos live here)
#   3  Network            - SMB / remote authentication
#   4  Batch   5 Service   7 Unlock
#   8  NetworkCleartext   - e.g. IIS basic auth
#   9  NewCredentials
#   10 RemoteInteractive  - RDP
#   11 CachedInteractive  - cached console logon
# ---------------------------------------------------------------------------
INTERACTIVE_LOGON_TYPES = ["2", "7", "11"]
DEFAULT_REMOTE_LOGON_TYPES = ["3", "8", "10"]

# Source IPs that carry no routing meaning. "Brute force from '-'" is an
# artefact, not a finding.
DEFAULT_NOISE_IPS = ["-", "::1", "127.0.0.1", "0.0.0.0", "::", "localhost"]

# Built-in identities that authenticate constantly during normal operation.
DEFAULT_NOISE_ACCOUNTS = [
    "system", "local service", "network service", "anonymous logon",
    "local system", "iusr", "dwm-1", "dwm-2", "dwm-3",
    "umfd-0", "umfd-1", "umfd-2", "font driver host",
]

# 4625 Status / SubStatus -> analyst-readable reason.
FAILURE_REASONS = {
    "0xc0000064": "user name does not exist",
    "0xc000006a": "bad password",
    "0xc000006d": "bad user name or password",
    "0xc000006e": "account restriction",
    "0xc000006f": "logon outside authorized hours",
    "0xc0000070": "logon from unauthorized workstation",
    "0xc0000071": "expired password",
    "0xc0000072": "account disabled",
    "0xc0000133": "clock skew between DC and client",
    "0xc0000193": "account expired",
    "0xc0000224": "user must change password",
    "0xc0000234": "account locked out",
}

# Suggests ACCOUNT ENUMERATION rather than password guessing.
ENUMERATION_STATUS = {"0xc0000064"}

# Kerberos 4771 pre-authentication failure codes.
KERBEROS_FAILURE_CODES = {
    "0x6": "client not found in Kerberos database (unknown account)",
    "0x7": "server not found in Kerberos database",
    "0x9": "password has expired",
    "0x10": "KDC has no support for the requested PA type",
    "0x12": "account disabled, expired, locked out, or logon-hours restricted",
    "0x17": "password has expired",
    "0x18": "pre-authentication failed (usually a bad password)",
    "0x1b": "server principal valid but no key",
    "0x20": "ticket has expired",
    "0x25": "clock skew between client and KDC too great",
    "0x37": "clock skew too great",
}
# Codes indicating the ACCOUNT does not exist -> enumeration rather than guessing.
KERBEROS_ENUMERATION_CODES = {"0x6"}
# Codes that are almost always benign infrastructure problems, not attacks.
KERBEROS_BENIGN_CODES = {"0x25", "0x37", "0x20", "0x10"}

# Kerberos ticket encryption types. RC4 (0x17) is legacy and is what
# Kerberoasting tools request because the hash is cheaper to crack -- but plenty
# of healthy estates still use it, so it is context, never proof.
TICKET_ENCRYPTION = {
    "0x1": "DES-CBC-CRC (obsolete)",
    "0x3": "DES-CBC-MD5 (obsolete)",
    "0x11": "AES128-CTS-HMAC-SHA1-96",
    "0x12": "AES256-CTS-HMAC-SHA1-96",
    "0x17": "RC4-HMAC (legacy)",
    "0x18": "RC4-HMAC-EXP (legacy)",
    "0xffffffff": "encryption type not recorded",
}
LEGACY_TICKET_ENCRYPTION = {"0x1", "0x3", "0x17", "0x18"}


def _default_powershell_keywords() -> list:
    # Deliberately omits bare "hidden" and bare "iex" -- both matched inside
    # ordinary words and produced false positives in v1.
    return [
        "encodedcommand", "-enc ", "frombase64string", "invoke-expression",
        "downloadstring", "downloadfile", "net.webclient",
        "new-object net.webclient", "invoke-webrequest", "invoke-restmethod",
        "start-bitstransfer", "executionpolicy bypass", "-executionpolicy bypass",
        "-w hidden", "-windowstyle hidden", "-nop ", "-noprofile",
        "iex(", "iex (", "| iex", ";iex",
    ]


def _default_lolbin_patterns() -> list:
    return [
        "-encodedcommand", "frombase64string", "regsvr32 /s /u", "regsvr32 /i:",
        "scrobj.dll", "certutil -urlcache", "certutil.exe -urlcache",
        "certutil -decode", "mshta ", "mshta.exe", "bitsadmin /transfer",
        "downloadstring", "downloadfile", "net.webclient",
    ]


def _default_privileged_groups() -> list:
    return [
        "administrators", "domain admins", "enterprise admins", "schema admins",
        "account operators", "backup operators", "server operators",
        "print operators", "domain controllers", "group policy creator owners",
        "dnsadmins",
    ]


def _default_suspicious_paths() -> list:
    return [
        "\\temp\\", "\\appdata\\", "\\users\\public", "\\programdata\\",
        "\\downloads\\", "\\windows\\tasks\\", "%temp%",
    ]


@dataclass
class DetectionConfig:
    """All tunable knobs for the detection engine."""

    # --- Brute force (repeated failures from one source) ---
    brute_force_window_minutes: int = 10
    brute_force_medium: int = 5
    brute_force_high: int = 10

    # --- Password spraying (one source, many distinct accounts) ---
    spray_window_minutes: int = 30
    spray_distinct_accounts: int = 10

    # --- Failed logons followed by a success ---
    failed_then_success_min_failures: int = 3
    failed_then_success_window_minutes: int = 30
    # Only REMOTE authentication yields a high-confidence "credentials guessed"
    # finding. A user mistyping at their own keyboard (type 2/11) is the most
    # common benign sequence in Windows and must never be flagged high.
    remote_logon_types: list = field(default_factory=lambda: list(DEFAULT_REMOTE_LOGON_TYPES))
    failed_then_success_require_same_ip: bool = True

    # --- Kerberos / authentication ---
    # 4771 pre-auth failures: same shape as 4625 brute force but a separate
    # event stream, so it gets its own thresholds.
    kerberos_failure_window_minutes: int = 10
    kerberos_failure_medium: int = 5
    kerberos_failure_high: int = 10
    # One source failing against many DISTINCT accounts (Kerberos spraying).
    kerberos_spray_distinct_accounts: int = 10
    # 4769 service-ticket burst: many DISTINCT SPNs requested by one account in a
    # short window is the observable shape of Kerberoasting enumeration.
    kerberoast_window_minutes: int = 10
    kerberoast_distinct_spns: int = 8
    # Lockouts (4740) from a single source affecting many accounts.
    lockout_multi_account_threshold: int = 3
    lockout_window_minutes: int = 30

    # --- Obfuscation ---
    # How many independent hiding techniques must be present before a command is
    # flagged purely for being obfuscated (no known-bad keyword required).
    obfuscation_min_signals: int = 2

    # --- Chaining windows ---
    chain_window_minutes: int = 30
    ps_clear_window_minutes: int = 60

    # --- Account / IP noise handling ---
    # Machine accounts (HOST$) and built-in identities authenticate constantly.
    # We DOWNGRADE rather than discard, so evidence stays visible as context and
    # we do not create a new blind spot.
    downgrade_machine_accounts: bool = True
    downgrade_noise_accounts: bool = True
    noise_accounts: list = field(default_factory=lambda: list(DEFAULT_NOISE_ACCOUNTS))
    noise_source_ips: list = field(default_factory=lambda: list(DEFAULT_NOISE_IPS))

    # --- Matching lists ---
    powershell_keywords: list = field(default_factory=_default_powershell_keywords)
    lolbin_patterns: list = field(default_factory=_default_lolbin_patterns)
    privileged_groups: list = field(default_factory=_default_privileged_groups)
    suspicious_service_paths: list = field(default_factory=_default_suspicious_paths)

    # --- Allow-lists (environment-specific known-good) ---
    allowlist_accounts: list = field(default_factory=list)
    allowlist_source_ips: list = field(default_factory=list)
    allowlist_hosts: list = field(default_factory=list)

    # --- Timestamps ---
    # Windows XML SystemTime is UTC. CSV/JSON exports may be local time.
    assume_naive_timestamps_utc: bool = True

    # Provenance (set by load(); not user-settable)
    _source_path: str = ""
    _source_sha256: str = ""

    # -------------------------------------------------------------------
    # Classification helpers
    # -------------------------------------------------------------------

    def is_machine_account(self, user: Any) -> bool:
        """HOST$ style computer account."""
        u = str(user or "").strip()
        return len(u) > 1 and u.endswith("$")

    def is_noise_account(self, user: Any) -> bool:
        """Built-in identity that authenticates as part of normal operation."""
        u = str(user or "").strip().lower()
        if not u:
            return False
        if self.downgrade_machine_accounts and self.is_machine_account(u):
            return True
        if self.downgrade_noise_accounts and u in {a.lower() for a in self.noise_accounts}:
            return True
        return False

    def is_noise_ip(self, ip: Any) -> bool:
        """Placeholder or loopback source address."""
        v = str(ip or "").strip().lower()
        return v == "" or v in {x.lower() for x in self.noise_source_ips}

    def is_routable_ip(self, ip: Any) -> bool:
        return not self.is_noise_ip(ip)

    def is_remote_logon(self, logon_type: Any) -> bool:
        return str(logon_type or "").strip() in set(self.remote_logon_types)

    def is_interactive_logon(self, logon_type: Any) -> bool:
        return str(logon_type or "").strip() in set(INTERACTIVE_LOGON_TYPES)

    def is_allowlisted(self, user: Any = None, source_ip: Any = None, host: Any = None) -> bool:
        if user and str(user).lower() in {a.lower() for a in self.allowlist_accounts}:
            return True
        if source_ip and str(source_ip) in set(self.allowlist_source_ips):
            return True
        if host and str(host).lower() in {h.lower() for h in self.allowlist_hosts}:
            return True
        return False

    def is_privileged_group(self, group: Any) -> bool:
        g = str(group or "").lower()
        return any(p in g for p in self.privileged_groups)

    def is_suspicious_path(self, path: Any) -> bool:
        p = str(path or "").lower()
        return any(s in p for s in self.suspicious_service_paths)

    # -------------------------------------------------------------------
    # Provenance
    # -------------------------------------------------------------------

    def deviations(self) -> dict:
        """Settings that differ from the shipped defaults.

        A reader must be able to see, at a glance, exactly how this run was
        tuned -- otherwise a report produced with a permissive config is
        indistinguishable from a default one.
        """
        defaults = DetectionConfig()
        changed: dict = {}
        for f in fields(self):
            if f.name.startswith("_"):
                continue
            mine = getattr(self, f.name)
            theirs = getattr(defaults, f.name)
            if mine == theirs:
                continue
            # Long keyword/pattern lists are summarized by size, not dumped.
            if isinstance(mine, list) and len(mine) > 6:
                changed[f.name] = f"{len(theirs)} -> {len(mine)} entries"
            elif f.name.startswith("allowlist_"):
                changed[f.name] = f"{len(mine)} entr{'y' if len(mine) == 1 else 'ies'}"
            else:
                changed[f.name] = {"default": theirs, "applied": mine}
        return changed

    def weakening_warnings(self) -> list:
        """Human-readable warnings for settings that materially REDUCE detection.

        Tuning is legitimate and necessary, but a config that quietly disables a
        detection should never be invisible in the report. These warnings are
        printed to the console and embedded in every report format.
        """
        d = DetectionConfig()
        warnings: list = []

        if self.brute_force_high > d.brute_force_high * 2:
            warnings.append(
                f"brute_force_high raised to {self.brute_force_high} (default {d.brute_force_high}): "
                "smaller password-guessing bursts will not be reported as high severity."
            )
        if self.brute_force_medium > d.brute_force_medium * 2:
            warnings.append(
                f"brute_force_medium raised to {self.brute_force_medium} "
                f"(default {d.brute_force_medium}): low-volume guessing will be missed entirely."
            )
        if self.spray_distinct_accounts > d.spray_distinct_accounts * 2:
            warnings.append(
                f"spray_distinct_accounts raised to {self.spray_distinct_accounts} "
                f"(default {d.spray_distinct_accounts}): narrower password spraying will be missed."
            )
        if self.failed_then_success_min_failures > d.failed_then_success_min_failures * 2:
            warnings.append(
                f"failed_then_success_min_failures raised to "
                f"{self.failed_then_success_min_failures} (default "
                f"{d.failed_then_success_min_failures}): quieter credential guessing will be missed."
            )
        if self.obfuscation_min_signals > d.obfuscation_min_signals * 2:
            warnings.append(
                f"obfuscation_min_signals raised to {self.obfuscation_min_signals} "
                f"(default {d.obfuscation_min_signals}): obfuscated commands with fewer "
                "concealment signals will not be flagged."
            )
        if not self.failed_then_success_require_same_ip:
            warnings.append(
                "failed_then_success_require_same_ip disabled: unrelated logons may be "
                "correlated, increasing false positives."
            )
        for name, minutes in (("brute_force_window_minutes", self.brute_force_window_minutes),
                              ("spray_window_minutes", self.spray_window_minutes)):
            if minutes < 2:
                warnings.append(
                    f"{name} shortened to {minutes} minute(s): activity spread over a longer "
                    "period will not cluster and may be missed."
                )
        if len(self.powershell_keywords) < len(d.powershell_keywords) // 2:
            warnings.append(
                f"powershell_keywords reduced to {len(self.powershell_keywords)} entries "
                f"(default {len(d.powershell_keywords)}): PowerShell coverage is significantly narrower."
            )
        if len(self.privileged_groups) < len(d.privileged_groups) // 2:
            warnings.append(
                f"privileged_groups reduced to {len(self.privileged_groups)} entries: "
                "additions to omitted groups will not be rated high severity."
            )

        total_allowlisted = (len(self.allowlist_accounts) + len(self.allowlist_source_ips)
                             + len(self.allowlist_hosts))
        if total_allowlisted:
            warnings.append(
                f"{total_allowlisted} allow-list entr{'y is' if total_allowlisted == 1 else 'ies are'} "
                "active: matching activity is excluded from correlation findings. "
                "See 'allowlist_suppressed_findings' for what was hidden."
            )
        return warnings

    @property
    def has_allowlists(self) -> bool:
        return bool(self.allowlist_accounts or self.allowlist_source_ips or self.allowlist_hosts)

    def without_allowlists(self) -> "DetectionConfig":
        """A copy with allow-lists cleared.

        Used to compute what the allow-lists actually suppressed: the same events
        are analyzed twice and the results diffed, so the report can name the
        findings that were hidden rather than merely noting that a list exists.
        """
        clone = replace(self, allowlist_accounts=[], allowlist_source_ips=[], allowlist_hosts=[])
        clone._source_path = self._source_path
        clone._source_sha256 = self._source_sha256
        return clone

    def provenance(self) -> dict:
        """Everything needed to reproduce this run -- WITHOUT leaking allow-list
        contents, which can name real accounts and IPs."""
        return {
            "config_applied": bool(self._source_path),
            "config_file": self._source_path,
            "config_sha256": self._source_sha256,
            "thresholds": {
                "brute_force_window_minutes": self.brute_force_window_minutes,
                "brute_force_medium": self.brute_force_medium,
                "brute_force_high": self.brute_force_high,
                "spray_window_minutes": self.spray_window_minutes,
                "spray_distinct_accounts": self.spray_distinct_accounts,
                "failed_then_success_min_failures": self.failed_then_success_min_failures,
                "failed_then_success_window_minutes": self.failed_then_success_window_minutes,
                "chain_window_minutes": self.chain_window_minutes,
                "obfuscation_min_signals": self.obfuscation_min_signals,
                "kerberos_failure_medium": self.kerberos_failure_medium,
                "kerberos_failure_high": self.kerberos_failure_high,
                "kerberos_spray_distinct_accounts": self.kerberos_spray_distinct_accounts,
                "kerberoast_distinct_spns": self.kerberoast_distinct_spns,
                "lockout_multi_account_threshold": self.lockout_multi_account_threshold,
                "ps_clear_window_minutes": self.ps_clear_window_minutes,
            },
            "remote_logon_types": list(self.remote_logon_types),
            "failed_then_success_require_same_ip": self.failed_then_success_require_same_ip,
            "downgrade_machine_accounts": self.downgrade_machine_accounts,
            "downgrade_noise_accounts": self.downgrade_noise_accounts,
            # Counts only -- never the values.
            "allowlisted_accounts": len(self.allowlist_accounts),
            "allowlisted_source_ips": len(self.allowlist_source_ips),
            "allowlisted_hosts": len(self.allowlist_hosts),
            # Exactly how this run was tuned, and whether that tuning weakens
            # detection. Without these a permissive config is invisible.
            "config_deviations_from_default": self.deviations(),
            "config_weakens_detection": bool(self.weakening_warnings()),
            "config_warnings": self.weakening_warnings(),
        }

    # -------------------------------------------------------------------
    # Loading + validation
    # -------------------------------------------------------------------

    _INT_FIELDS = (
        "brute_force_window_minutes", "brute_force_medium", "brute_force_high",
        "obfuscation_min_signals",
        "kerberos_failure_window_minutes", "kerberos_failure_medium",
        "kerberos_failure_high", "kerberos_spray_distinct_accounts",
        "kerberoast_window_minutes", "kerberoast_distinct_spns",
        "lockout_multi_account_threshold", "lockout_window_minutes",
        "spray_window_minutes", "spray_distinct_accounts",
        "failed_then_success_min_failures", "failed_then_success_window_minutes",
        "chain_window_minutes", "ps_clear_window_minutes",
    )
    _BOOL_FIELDS = (
        "failed_then_success_require_same_ip", "downgrade_machine_accounts",
        "downgrade_noise_accounts", "assume_naive_timestamps_utc",
    )
    _LIST_FIELDS = (
        "remote_logon_types", "noise_accounts", "noise_source_ips",
        "powershell_keywords", "lolbin_patterns", "privileged_groups",
        "suspicious_service_paths", "allowlist_accounts", "allowlist_source_ips",
        "allowlist_hosts",
    )

    def validate(self) -> None:
        """Reject configs that are malformed, impossible, or that would silently
        disable detection."""
        for name in self._INT_FIELDS:
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int):
                raise ConfigurationError(
                    f"'{name}' must be an integer, got {type(v).__name__}: {v!r}"
                )
            if v <= 0:
                raise ConfigurationError(f"'{name}' must be greater than 0, got {v}")

        for name in self._BOOL_FIELDS:
            if not isinstance(getattr(self, name), bool):
                raise ConfigurationError(f"'{name}' must be true or false")

        for name in self._LIST_FIELDS:
            v = getattr(self, name)
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ConfigurationError(f"'{name}' must be a list of strings")

        if self.kerberos_failure_medium > self.kerberos_failure_high:
            raise ConfigurationError(
                f"kerberos_failure_medium ({self.kerberos_failure_medium}) must be <= "
                f"kerberos_failure_high ({self.kerberos_failure_high})"
            )
        if self.brute_force_medium > self.brute_force_high:
            raise ConfigurationError(
                f"brute_force_medium ({self.brute_force_medium}) must be <= "
                f"brute_force_high ({self.brute_force_high})"
            )

        if not self.remote_logon_types:
            raise ConfigurationError(
                "remote_logon_types cannot be empty -- authentication correlation would stop."
            )
        valid_types = {str(i) for i in range(0, 14)}
        bad = [t for t in self.remote_logon_types if t not in valid_types]
        if bad:
            raise ConfigurationError(
                f"remote_logon_types contains invalid Windows logon type(s): {bad}. "
                "Valid values are '0'-'13' (3=Network, 8=NetworkCleartext, 10=RDP)."
            )
        overlap = sorted(set(self.remote_logon_types) & set(INTERACTIVE_LOGON_TYPES))
        if overlap:
            raise ConfigurationError(
                f"remote_logon_types must not include interactive logon types {overlap}; "
                "a console logon is not remote authentication."
            )

    @classmethod
    def load(cls, path: Any = None) -> "DetectionConfig":
        cfg = cls()
        if not path:
            cfg.validate()
            return cfg

        p = Path(path)
        if not p.exists():
            raise ConfigurationError(f"Config file not found: {p}")

        raw = p.read_bytes()
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConfigurationError(f"Config file is not valid JSON ({p.name}): {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigurationError(f"Config file must contain a JSON object ({p.name}).")

        data = {k: v for k, v in data.items() if not str(k).startswith("_")}

        valid = {f.name for f in fields(cls) if not f.name.startswith("_")}
        unknown = set(data) - valid
        if unknown:
            raise ConfigurationError(
                f"Unknown config key(s): {', '.join(sorted(unknown))}. "
                f"Valid keys: {', '.join(sorted(valid))}"
            )

        for key, value in data.items():
            setattr(cfg, key, value)

        cfg._source_path = p.name
        cfg._source_sha256 = hashlib.sha256(raw).hexdigest()
        cfg.validate()
        return cfg
