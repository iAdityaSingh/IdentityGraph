"""
Maps structural findings from the access graph (nested group escalation,
service accounts in privileged groups, SoD conflicts) to MITRE ATT&CK
technique IDs, so findings can be reported the way a SOC/red-team
deliverable normally is.
"""

ATTACK_TECHNIQUE_LIBRARY = {
    "nested_group_escalation": {
        "technique_id": "T1078.003",
        "technique_name": "Valid Accounts: Local Accounts",
        "tactic": "Privilege Escalation",
        "note": (
            "Escalation via nested group membership (e.g. Helpdesk -> Backup "
            "Operators -> effective Domain Admin rights) mirrors real-world "
            "AD attack paths commonly surfaced by BloodHound."
        ),
    },
    "service_account_in_privileged_group": {
        "technique_id": "T1078.002",
        "technique_name": "Valid Accounts: Domain Accounts",
        "tactic": "Persistence / Privilege Escalation",
        "note": (
            "Service accounts sitting inside privileged groups are a common "
            "persistence mechanism — they're rarely monitored as closely as "
            "human admin accounts and often have non-expiring credentials."
        ),
    },
    "sod_conflict": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion / Fraud Enablement",
        "note": (
            "SoD conflicts aren't a technical exploit, but they let a single "
            "authenticated user complete an entire fraudulent transaction "
            "cycle without needing to escalate privileges at all — the "
            "'attack path' is procedural, not technical."
        ),
    },
    "path_to_full_access": {
        "technique_id": "T1484",
        "technique_name": "Domain or Tenant Policy Modification (analog)",
        "tactic": "Privilege Escalation",
        "note": (
            "Any discovered path terminating in SAP_ALL or Domain Admin "
            "equivalent access represents a full-compromise chokepoint — "
            "these are the paths defenders should prioritize breaking first."
        ),
    },
}
