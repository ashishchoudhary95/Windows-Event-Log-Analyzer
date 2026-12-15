"""Plain-language analyst guidance for each detection category.

Every detection carries a ``guidance_key``. This module maps that key to
human-readable guidance: what the finding may mean, benign explanations to rule
out, a recommended first step, investigation steps, and evidence to collect.

The goal is to help a junior SOC analyst act on a finding without assuming the
worst. Guidance is advisory, not authoritative.
"""

from __future__ import annotations

from typing import Any

GUIDANCE: dict[str, dict[str, Any]] = {
    "failed_logon": {
        "meaning": "One or more sign-in attempts failed. In isolation this is common and usually benign.",
        "possible_causes": [
            "User mistyped their password or is using an expired/locked account.",
            "A stale service or scheduled task is using old credentials.",
            "Early stage of a password-guessing (brute force) attempt.",
        ],
        "recommended_first_step": "Confirm whether the account owner was actively trying to sign in around this time.",
        "investigation_steps": [
            "Group failures by account and source IP to see if a pattern is forming.",
            "Check the logon type (remote/network vs interactive) and source workstation.",
            "Look for a later successful logon from the same source or account.",
        ],
        "evidence_to_collect": "Source IP, workstation name, logon type, and count of failures per account.",
    },
    "successful_logon": {
        "meaning": "An account signed in successfully. Recorded for timeline context.",
        "possible_causes": [
            "Normal user or service authentication.",
            "Legitimate remote administration.",
            "A successful logon following repeated failures (possible compromised credentials).",
        ],
        "recommended_first_step": "Verify the logon is expected for this account, time, and source.",
        "investigation_steps": [
            "Check whether failed logons preceded this success for the same account/IP.",
            "Confirm the source IP and logon type match the user's normal behavior.",
            "Review what the account did immediately after signing in.",
        ],
        "evidence_to_collect": "Account name, source IP, logon type, and subsequent process/account activity.",
    },
    "brute_force": {
        "meaning": "Repeated failed logons in a short window suggest password guessing or spraying.",
        "possible_causes": [
            "A misconfigured application or device retrying bad credentials.",
            "A user locked out after several bad attempts.",
            "An actual brute-force or password-spray attack.",
        ],
        "recommended_first_step": "Identify the source IP and whether it is internal, known, or external/untrusted.",
        "investigation_steps": [
            "Determine which accounts were targeted and whether any succeeded.",
            "Check if the source IP appears in other alerts or threat intel.",
            "Consider blocking or rate-limiting the source if it is not legitimate (via your normal change process).",
        ],
        "evidence_to_collect": "Source IP, targeted accounts, failure count, time window, and any following success.",
    },
    "successful_brute_force": {
        "meaning": "Many failed logons followed by a success for the same account/IP may indicate guessed or sprayed credentials that worked.",
        "possible_causes": [
            "The legitimate user finally typed the correct password after mistakes.",
            "Credentials were guessed or previously stolen and are now valid.",
        ],
        "recommended_first_step": "Treat the account as potentially compromised until proven otherwise; confirm with the owner.",
        "investigation_steps": [
            "Review all actions taken after the successful logon (new users, services, scripts).",
            "Force a password reset and check for MFA on the account.",
            "Correlate the source IP with other hosts to gauge blast radius.",
        ],
        "evidence_to_collect": "Failure count, success timestamp, source IP, and post-logon activity for the account.",
    },
    "account_created": {
        "meaning": "A new user account was created. Attackers create accounts for persistence.",
        "possible_causes": [
            "Legitimate onboarding or IT provisioning.",
            "Automated account creation by an approved system.",
            "Attacker establishing a backdoor account.",
        ],
        "recommended_first_step": "Confirm the creation was requested and performed by an authorized admin.",
        "investigation_steps": [
            "Identify who created the account and from which host.",
            "Check whether the new account was quickly added to privileged groups.",
            "Verify the account against your provisioning/ticketing records.",
        ],
        "evidence_to_collect": "New account name, creator account, host, and any follow-on group changes.",
    },
    "account_enabled": {
        "meaning": "A previously disabled account was enabled, which can re-activate a dormant backdoor.",
        "possible_causes": [
            "Legitimate re-enablement of a returning employee or service account.",
            "Attacker reviving an old or hidden account.",
        ],
        "recommended_first_step": "Confirm the account is expected to be active again.",
        "investigation_steps": [
            "Identify who enabled it and whether a ticket exists.",
            "Check the account's last activity before it was disabled.",
            "Watch for logons from this account after enablement.",
        ],
        "evidence_to_collect": "Account name, actor, timestamp, and subsequent logon activity.",
    },
    "privileged_group_add": {
        "meaning": "An account was added to a privileged group (e.g., Administrators). This grants elevated rights.",
        "possible_causes": [
            "Legitimate role change approved by IT.",
            "Attacker escalating privileges for a controlled account.",
        ],
        "recommended_first_step": "Confirm the membership change was authorized and matches the user's role.",
        "investigation_steps": [
            "Identify who made the change and the target account.",
            "Check whether the target account was recently created.",
            "Review actions performed by the elevated account afterward.",
        ],
        "evidence_to_collect": "Group name, member added, actor account, and timing relative to account creation.",
    },
    "service_installed": {
        "meaning": "A new Windows service was installed. Services run with high privilege and survive reboots -- a common persistence method.",
        "possible_causes": [
            "Legitimate software or driver installation.",
            "Approved management/monitoring agent deployment.",
            "Attacker installing a malicious service for persistence.",
        ],
        "recommended_first_step": "Inspect the service's binary/image path and whether it lives in a suspicious location (e.g., Temp).",
        "investigation_steps": [
            "Verify the service binary is signed and expected.",
            "Check which account installed the service and when.",
            "Correlate with any preceding logon or account activity.",
        ],
        "evidence_to_collect": "Service name, image path, installing account, and file hash of the binary.",
    },
    "scheduled_task": {
        "meaning": "A scheduled task was created. Tasks are frequently abused for persistence and execution.",
        "possible_causes": [
            "Legitimate maintenance, backup, or update job.",
            "Approved software creating a helper task.",
            "Attacker scheduling recurring malicious execution.",
        ],
        "recommended_first_step": "Review what command/program the task runs and on what trigger.",
        "investigation_steps": [
            "Identify who created the task and from which host.",
            "Inspect the task action for scripts, encoded commands, or odd paths.",
            "Check whether the task runs as SYSTEM or a privileged account.",
        ],
        "evidence_to_collect": "Task name, action/command, trigger, author, and run-as account.",
    },
    "log_cleared": {
        "meaning": "The Windows Security event log was cleared, which can be an attempt to hide activity.",
        "possible_causes": [
            "Routine administrator maintenance or log rotation.",
            "Troubleshooting that involved clearing logs.",
            "Attacker destroying evidence after intrusion (defense evasion).",
        ],
        "recommended_first_step": "Confirm which account cleared the log and whether the action was expected.",
        "investigation_steps": [
            "Examine surrounding events immediately before the clear event.",
            "Review administrator activity and change tickets for that window.",
            "Check forwarded logs, SIEM, or backups that may retain the cleared entries.",
        ],
        "evidence_to_collect": "Actor account, timestamp, and any centralized/forwarded copies of the logs.",
    },
    "suspicious_powershell": {
        "meaning": "A PowerShell script block contained keywords often seen in malicious activity (encoding, download, execution).",
        "possible_causes": [
            "Legitimate administration that happens to use encoding or downloads.",
            "Security tooling running approved scripts.",
            "Malicious download-and-execute or obfuscated payload.",
        ],
        "recommended_first_step": "Read the full script block to understand what it actually does.",
        "investigation_steps": [
            "Decode any base64/encoded command to reveal the real intent.",
            "Identify the user and parent process that launched PowerShell.",
            "Check for network connections or files created by the script.",
        ],
        "evidence_to_collect": "Full script block text, decoded command, user, parent process, and any URLs/hosts contacted.",
    },
    "suspicious_process": {
        "meaning": "A process was launched with a command line pattern commonly abused by attackers (LOLBins, encoded commands).",
        "possible_causes": [
            "Legitimate administrative or software behavior using these tools.",
            "Approved scripts invoking system utilities.",
            "Attacker abusing built-in tools (living off the land) to run payloads.",
        ],
        "recommended_first_step": "Examine the full command line and the parent process that spawned it.",
        "investigation_steps": [
            "Decode encoded arguments and resolve any downloaded content.",
            "Confirm whether the parent/child process relationship is expected.",
            "Look for follow-on activity such as new files, services, or network calls.",
        ],
        "evidence_to_collect": "Full command line, parent process, user, and any files or connections created.",
    },
    "generic": {
        "meaning": "A noteworthy event was recorded.",
        "possible_causes": ["Normal activity.", "Part of a larger sequence worth reviewing."],
        "recommended_first_step": "Review the event in the context of surrounding activity.",
        "investigation_steps": ["Check nearby events on the same host and account."],
        "evidence_to_collect": "Host, account, and surrounding timeline.",
    },
    "obfuscated_command": {
        "recommended_first_step": "Decode the command and read what it actually does before "
                                  "judging it.",
        "possible_causes": [
            "A deployment or management platform (SCCM, Intune, RMM) issuing encoded commands.",
            "An installer or minifier that legitimately packs its own script.",
            "An attacker concealing a payload from logging and keyword-based detection.",
        ],
        "investigation_steps": [
            "Decode any base64 payload and review the resulting command in full.",
            "Identify the parent process and the account that launched it.",
            "Check whether this source regularly emits encoded commands (if so, allow-list it).",
            "Look for follow-on activity: network connections, new files, services, or tasks.",
        ],
    },
    "kerberos_failure": {
        "recommended_first_step": "Read the Kerberos failure code first -- it distinguishes a bad "
                                  "password from an unknown account or a clock-skew fault.",
        "possible_causes": [
            "A user mistyping their domain password.",
            "A phone, mapped drive, or saved credential still presenting an old password.",
            "A service account or scheduled task with outdated credentials.",
            "Clock skew or an unsupported encryption type (infrastructure, not attack).",
            "Password guessing or account enumeration against the domain.",
        ],
        "investigation_steps": [
            "Group the failures by account and source IP to see the shape of the activity.",
            "Check whether failure code 0x6 (client not found) dominates -- that is enumeration.",
            "Identify the source device and whether it is a known client.",
            "Look for a successful authentication or a lockout shortly afterwards.",
        ],
    },
    "account_lockout": {
        "recommended_first_step": "Identify the caller computer or source IP that drove the "
                                  "failures, then ask the account owner what device they use.",
        "possible_causes": [
            "A saved password on a phone, tablet, or mapped drive after a password change.",
            "A scheduled task or service running with an outdated password.",
            "A user repeatedly mistyping their password.",
            "Deliberate password guessing against the account.",
            "A misconfigured deployment tool authenticating with one stale credential.",
        ],
        "investigation_steps": [
            "Correlate with 4625 and 4771 failures for the same account before the lockout.",
            "Determine whether the failures share a single routable source IP.",
            "Check whether several different accounts locked out in the same window.",
            "Confirm with the account owner before treating this as an attack.",
        ],
    },
    "explicit_credentials": {
        "recommended_first_step": "Identify the process that supplied the credentials and whether "
                                  "that operator legitimately administers this host.",
        "possible_causes": [
            "RunAs used by an administrator.",
            "A scheduled task or service starting under a different account.",
            "Backup, deployment, or remote-administration tooling.",
            "An attacker using stolen credentials to act as another user.",
        ],
        "investigation_steps": [
            "Review what the target account did immediately afterwards.",
            "Check whether the target account is privileged.",
            "Confirm the process supplying the credentials is expected on this host.",
            "Look for service or scheduled-task creation in the same window.",
        ],
    },
    "kerberoasting": {
        "recommended_first_step": "Identify the requesting account and whether it is a service "
                                  "discovery, monitoring, or scanning tool.",
        "possible_causes": [
            "Service discovery, inventory, or monitoring software enumerating SPNs.",
            "Backup or vulnerability-scanning tools authenticating to many services.",
            "A user legitimately accessing many services in a short period.",
            "An attacker harvesting service tickets to crack offline (Kerberoasting).",
        ],
        "investigation_steps": [
            "List the SPNs requested and check whether they map to real, used services.",
            "Check whether the requesting account normally touches these services.",
            "Review the encryption types, remembering legacy RC4 is common legitimately.",
            "Look for other suspicious behaviour by the same account in the same window.",
            "Note that this log cannot show offline cracking; further telemetry is needed.",
        ],
    },
}


def get_guidance(key: str) -> dict[str, Any]:
    """Return the guidance block for a key, falling back to a generic block."""
    return GUIDANCE.get(key, GUIDANCE["generic"])
