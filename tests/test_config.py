"""Configuration loading, validation, and helper tests."""

from __future__ import annotations

import json

import pytest

from config import RULESET_VERSION, ConfigurationError, DetectionConfig


def test_defaults_are_sane():
    c = DetectionConfig()
    assert c.brute_force_medium < c.brute_force_high
    assert c.powershell_keywords and c.privileged_groups and c.lolbin_patterns
    assert RULESET_VERSION


def test_load_without_path_returns_defaults():
    assert DetectionConfig.load(None).brute_force_high == DetectionConfig().brute_force_high


def test_load_overlays_only_given_keys(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"brute_force_high": 99}), encoding="utf-8")
    c = DetectionConfig.load(p)
    assert c.brute_force_high == 99
    assert c.brute_force_medium == DetectionConfig().brute_force_medium  # untouched


def test_unknown_key_rejected(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"bogus": 1}), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Unknown config key"):
        DetectionConfig.load(p)


def test_invalid_json_rejected(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        DetectionConfig.load(p)


def test_missing_file_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="not found"):
        DetectionConfig.load(tmp_path / "nope.json")


# --- strict validation (D9) ---

def _write(tmp_path, obj):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def test_wrong_type_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="must be an integer"):
        DetectionConfig.load(_write(tmp_path, {"brute_force_medium": "abc"}))


def test_negative_threshold_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="greater than 0"):
        DetectionConfig.load(_write(tmp_path, {"brute_force_medium": -1}))


def test_zero_window_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="greater than 0"):
        DetectionConfig.load(_write(tmp_path, {"brute_force_window_minutes": 0}))


def test_threshold_ordering_enforced(tmp_path):
    with pytest.raises(ConfigurationError, match="must be <="):
        DetectionConfig.load(_write(tmp_path, {"brute_force_medium": 20, "brute_force_high": 5}))


def test_invalid_logon_type_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="invalid Windows logon type"):
        DetectionConfig.load(_write(tmp_path, {"remote_logon_types": ["99"]}))


def test_interactive_logon_type_rejected_as_remote(tmp_path):
    """Declaring type 2 'remote' would resurrect the console-typo false positive."""
    with pytest.raises(ConfigurationError, match="not remote authentication"):
        DetectionConfig.load(_write(tmp_path, {"remote_logon_types": ["2", "3"]}))


def test_empty_remote_logon_types_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="cannot be empty"):
        DetectionConfig.load(_write(tmp_path, {"remote_logon_types": []}))


def test_malformed_list_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="list of strings"):
        DetectionConfig.load(_write(tmp_path, {"allowlist_accounts": [1, 2]}))


def test_bool_field_type_checked(tmp_path):
    with pytest.raises(ConfigurationError, match="true or false"):
        DetectionConfig.load(_write(tmp_path, {"downgrade_machine_accounts": "yes"}))


def test_valid_custom_config_loads(tmp_path):
    cfg = DetectionConfig.load(_write(tmp_path, {
        "brute_force_medium": 3, "brute_force_high": 6,
        "remote_logon_types": ["3", "10"], "allowlist_accounts": ["svc_backup"],
    }))
    assert cfg.brute_force_medium == 3 and cfg.remote_logon_types == ["3", "10"]


def test_config_hash_recorded(tmp_path):
    cfg = DetectionConfig.load(_write(tmp_path, {"brute_force_high": 11}))
    prov = cfg.provenance()
    assert prov["config_applied"] is True
    assert len(prov["config_sha256"]) == 64


def test_default_config_provenance():
    prov = DetectionConfig().provenance()
    assert prov["config_applied"] is False
    assert prov["thresholds"]["brute_force_high"] == 10


def test_provenance_reports_counts_not_sensitive_values():
    cfg = DetectionConfig(allowlist_accounts=["ceo_admin"], allowlist_source_ips=["10.1.2.3"])
    prov = cfg.provenance()
    assert prov["allowlisted_accounts"] == 1 and prov["allowlisted_source_ips"] == 1
    assert "ceo_admin" not in json.dumps(prov)
    assert "10.1.2.3" not in json.dumps(prov)


def test_account_and_ip_classification():
    c = DetectionConfig()
    assert c.is_machine_account("WKS-07$") and not c.is_machine_account("jsmith")
    assert c.is_noise_account("SYSTEM") and c.is_noise_account("HOST$")
    assert not c.is_noise_account("jsmith")
    assert c.is_noise_ip("-") and c.is_noise_ip("::1") and c.is_noise_ip("127.0.0.1")
    assert c.is_routable_ip("203.0.113.9")
    assert c.is_remote_logon("3") and not c.is_remote_logon("2")
    assert c.is_interactive_logon("2") and c.is_interactive_logon("11")


def test_privileged_group_matching():
    c = DetectionConfig()
    assert c.is_privileged_group("Domain Admins")
    assert c.is_privileged_group("BUILTIN\\Administrators")
    assert not c.is_privileged_group("Marketing-ReadOnly")


def test_suspicious_path_matching():
    c = DetectionConfig()
    assert c.is_suspicious_path("C:\\Windows\\Temp\\x.exe")
    assert c.is_suspicious_path("C:\\Users\\Public\\a.exe")
    assert not c.is_suspicious_path("C:\\Program Files\\App\\app.exe")


def test_allowlist_matching():
    c = DetectionConfig(allowlist_accounts=["svc_backup"], allowlist_source_ips=["10.0.0.5"])
    assert c.is_allowlisted(user="SVC_BACKUP")     # case-insensitive
    assert c.is_allowlisted(source_ip="10.0.0.5")
    assert not c.is_allowlisted(user="attacker", source_ip="1.2.3.4")


def test_underscore_keys_treated_as_comments(tmp_path):
    """JSON has no comments, so '_'-prefixed keys are ignored rather than rejected."""
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"_comment": "hi", "brute_force_high": 7}), encoding="utf-8")
    assert DetectionConfig.load(p).brute_force_high == 7


def test_shipped_example_config_is_valid():
    from pathlib import Path
    example = Path(__file__).resolve().parent.parent / "config.example.json"
    assert DetectionConfig.load(example).brute_force_high > 0


# =========================================================================
# CONFIG TRANSPARENCY
# Tuning is legitimate, but it must never be invisible. A report produced with
# an allow-list or a weakened threshold must say so, and must state what was
# hidden -- otherwise a tuned run is indistinguishable from a clean one.
# =========================================================================

def test_deviations_lists_only_changed_settings():
    cfg = DetectionConfig(brute_force_high=50)
    dev = cfg.deviations()
    assert "brute_force_high" in dev
    assert dev["brute_force_high"] == {"default": 10, "applied": 50}
    assert "spray_window_minutes" not in dev, "unchanged settings must not be listed"


def test_default_config_reports_no_deviations_and_no_warnings():
    cfg = DetectionConfig()
    assert cfg.deviations() == {}
    assert cfg.weakening_warnings() == []
    assert cfg.provenance()["config_weakens_detection"] is False


def test_allowlist_deviation_reports_count_not_values():
    cfg = DetectionConfig(allowlist_accounts=["ceo_secret"], allowlist_source_ips=["10.9.9.9"])
    dumped = json.dumps(cfg.deviations())
    assert "ceo_secret" not in dumped and "10.9.9.9" not in dumped
    assert "1 entry" in dumped


@pytest.mark.parametrize("kwargs,expected", [
    ({"brute_force_high": 90}, "brute_force_high"),
    ({"brute_force_medium": 40}, "brute_force_medium"),
    ({"spray_distinct_accounts": 50}, "spray_distinct_accounts"),
    ({"failed_then_success_min_failures": 20}, "failed_then_success_min_failures"),
    ({"obfuscation_min_signals": 9}, "obfuscation_min_signals"),
    ({"failed_then_success_require_same_ip": False}, "require_same_ip"),
    ({"powershell_keywords": ["iex"]}, "powershell_keywords"),
    ({"privileged_groups": ["administrators"]}, "privileged_groups"),
])
def test_weakening_settings_produce_a_warning(kwargs, expected):
    warnings = " ".join(DetectionConfig(**kwargs).weakening_warnings())
    assert expected in warnings, f"{kwargs} weakens detection but produced no warning"


def test_allowlist_presence_is_always_warned():
    cfg = DetectionConfig(allowlist_accounts=["svc"])
    assert any("allow-list" in w for w in cfg.weakening_warnings())
    assert cfg.provenance()["config_weakens_detection"] is True


def test_without_allowlists_clears_only_allowlists():
    cfg = DetectionConfig(allowlist_accounts=["a"], allowlist_source_ips=["1.2.3.4"],
                          allowlist_hosts=["H"], brute_force_high=7)
    bare = cfg.without_allowlists()
    assert bare.has_allowlists is False
    assert bare.brute_force_high == 7, "other tuning must be preserved"
    assert cfg.has_allowlists is True, "the original must not be mutated"
