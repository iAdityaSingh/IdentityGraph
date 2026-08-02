"""
Turns raw findings (attack paths + SoD conflicts) into a GRC-style
risk report in Markdown, with a severity rating, MITRE ATT&CK mapping,
and remediation guidance for each finding — the same structure a real
access-review / risk-assessment deliverable would use.
"""

from datetime import date
from mitre_mapping import ATTACK_TECHNIQUE_LIBRARY


def _classify_path_finding(finding: dict) -> str:
    involved = " ".join(finding["relations"])
    if "member_of" in involved and finding["hops"] >= 3:
        return "nested_group_escalation"
    return "path_to_full_access"


def _severity_for_hops(hops: int) -> str:
    if hops <= 2:
        return "CRITICAL"
    if hops <= 4:
        return "HIGH"
    return "MEDIUM"


def generate_report(attack_paths: list, sod_findings: list, out_path: str):
    lines = []
    lines.append("# IAM Attack Path & Access Risk Report")
    lines.append(f"_Generated {date.today().isoformat()} — sample data, fictional org 'Contoso Retail'_\n")

    lines.append("## Executive Summary\n")
    lines.append(
        f"This assessment analyzed the organization's identity and access graph "
        f"(Active Directory groups + SAP role assignments) and identified "
        f"**{len(attack_paths)} privilege-escalation path(s)** to critical access "
        f"and **{len(sod_findings)} Segregation of Duties conflict(s)**. "
        f"Findings below are ranked by severity and mapped to MITRE ATT&CK "
        f"where applicable, with remediation guidance for each.\n"
    )

    lines.append("## Section 1 — Privilege Escalation Attack Paths\n")
    if not attack_paths:
        lines.append("No attack paths to critical access were found.\n")
    for i, f in enumerate(sorted(attack_paths, key=lambda x: x["hops"]), 1):
        category = _classify_path_finding(f)
        technique = ATTACK_TECHNIQUE_LIBRARY[category]
        severity = _severity_for_hops(f["hops"])
        path_str = " -> ".join(f["path"])

        lines.append(f"### Finding AP-{i:03d}: {f['user']} to {f['target']} [{severity}]")
        lines.append(f"- **Path:** `{path_str}`")
        lines.append(f"- **Hops:** {f['hops']}")
        lines.append(f"- **MITRE ATT&CK:** {technique['technique_id']} — {technique['technique_name']} ({technique['tactic']})")
        lines.append(f"- **Why it matters:** {technique['note']}")
        lines.append(
            "- **Remediation:** Break the escalation chain at the shortest "
            "hop — remove the nested group grant or require just-in-time "
            "elevation (PAM/PIM) instead of standing membership.\n"
        )

    lines.append("## Section 2 — Segregation of Duties (SoD) Conflicts\n")
    if not sod_findings:
        lines.append("No SoD conflicts were found.\n")
    for i, f in enumerate(sod_findings, 1):
        lines.append(f"### Finding SOD-{i:03d}: {f['rule_name']} — {f['user']} [HIGH]")
        lines.append(f"- **Rule:** {f['rule_id']}")
        lines.append(f"- **Conflicting access:** {', '.join(f['conflicting_access'])}")
        lines.append(f"- **Business risk:** {f['business_risk']}")
        lines.append(f"- **Control framework:** {f['control_framework']}")
        lines.append(
            "- **Remediation:** Remove one of the two conflicting roles, or "
            "if both are required for business reasons, implement a "
            "compensating control (mandatory dual-approval workflow + "
            "quarterly access review) and document the risk acceptance.\n"
        )

    lines.append("## Section 3 — Prioritized Remediation Roadmap\n")
    lines.append("| Priority | Finding | Action | Owner |")
    lines.append("|---|---|---|---|")
    row_num = 1
    for f in sorted(attack_paths, key=lambda x: x["hops"])[:3]:
        lines.append(f"| P{row_num} | AP path to {f['target']} | Break shortest escalation hop | IAM Team |")
        row_num += 1
    for f in sod_findings:
        lines.append(f"| P{row_num} | {f['rule_id']} — {f['user']} | Revoke conflicting role or add compensating control | Process Owner |")
        row_num += 1

    with open(out_path, "w") as out:
        out.write("\n".join(lines))
