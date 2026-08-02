# IdentityGraph

**[🔗 Live Demo](https://identitygraph.onrender.com)** — try it yourself, no install needed
*(free-tier hosting: first load may take ~20–30 seconds to wake up)*

Graph-based identity attack path & privilege risk analyzer.

A tool that models an organization's identity and access graph (Active
Directory-style groups **and** SAP-style role assignments), automatically
discovers privilege-escalation attack paths to critical access, detects
Segregation of Duties (SoD) conflicts, and generates a GRC-style Markdown
risk report — mapped to MITRE ATT&CK — with a prioritized remediation
roadmap.

## Why this exists

Two disciplines usually stay siloed:

- **Red team / attack-path analysis** (e.g. BloodHound for AD) — finds how
  an attacker gets from a low-privilege account to full domain control.
- **GRC / Access Governance** (e.g. SAP GRC Access Control) — finds where
  a single user holds two roles that conflict on paper (Segregation of
  Duties), which is a compliance and fraud risk, not a technical exploit.

This project treats them as the same underlying problem: **an access
graph with paths that shouldn't exist.** It applies graph-based
attack-path discovery to both AD-style group nesting *and* SAP-style
authorization assignments, and reports on both in a single pass.

## How it works

```
sample_data/org_access.json   →  iam_graph.py (builds directed graph)
                                       │
                     ┌─────────────────┴─────────────────┐
                     ▼                                     ▼
     find_attack_paths()                        check_sod_conflicts()
     (graph traversal to critical                (SAP GRC-style rule
      access nodes, e.g. Domain                   matching against
      Admins / SAP_ALL)                           direct role grants)
                     │                                     │
                     └─────────────────┬─────────────────┘
                                        ▼
                          mitre_mapping.py (ATT&CK technique tagging)
                                        ▼
                        report_generator.py (Markdown risk report)
```

## Usage — command line

```bash
pip install -r requirements.txt
python3 main.py --input sample_data/org_access.json --output report.md
```

This runs against the included fictional sample org ("Contoso Retail")
and produces `report.md` — a full risk report with severity ratings,
MITRE ATT&CK mappings, and a prioritized remediation table.

## Usage — web UI

A local dashboard is included for interactively editing the access
graph and running analysis with a click, instead of hand-editing JSON.

```bash
pip install -r requirements.txt
cd webapp
python3 app.py
```

Then open **http://127.0.0.1:5000** in a browser. From there you can:

- **Add member** — adds a person to the graph
- **Add access node** — adds a group or SAP role
- **Grant access** — connects two existing entities (e.g. "user X is
  member_of group Y")
- Click **×** next to any grant in the right-hand list to revoke it
- **Run analysis** — re-runs the attack-path search and SoD check live,
  highlights any discovered attack path in red directly on the graph,
  and lists every finding with severity below
- **Reset to sample data** — restores the original fictional dataset

## Extending it

- **Point it at real (sanitized) data:** export AD group memberships via
  PowerShell (`Get-ADGroupMember`) or SAP role assignments via `SUIM`
  transactions, reshape into the JSON schema in `sample_data/`, and rerun.
- **Add more SoD rules:** `sod_rules.py` is a plain list of `SoDRule`
  objects — extend it with your own organization's conflict matrix.
- **Add more ATT&CK mappings:** `mitre_mapping.py` is a simple dict —
  add entries for other structural patterns you want tagged.

## What this demonstrates

- Graph-based attacker-path reasoning (the same core idea behind
  BloodHound, applied generically)
- Practical understanding of SAP authorization risk and SoD conflicts —
  the actual subject matter of SAP GRC Access Control
- MITRE ATT&CK-aligned reporting, the format SOC/red-team findings are
  expected to be delivered in
- Ability to translate a technical finding into a business-risk /
  compliance-framework statement (SOX/COSO) — the language GRC and audit
  stakeholders actually use

## Disclaimer

All data in `sample_data/` is fictional, generated for demonstration
purposes only. No real organization, system, or individual is represented.
