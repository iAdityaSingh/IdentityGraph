# IAM Attack Path & Access Risk Report
_Generated 2026-08-02 — sample data, fictional org 'Contoso Retail'_

## Executive Summary

This assessment analyzed the organization's identity and access graph (Active Directory groups + SAP role assignments) and identified **6 privilege-escalation path(s)** to critical access and **2 Segregation of Duties conflict(s)**. Findings below are ranked by severity and mapped to MITRE ATT&CK where applicable, with remediation guidance for each.

## Section 1 — Privilege Escalation Attack Paths

### Finding AP-001: user:svc_backup to group:domain_admins [CRITICAL]
- **Path:** `user:svc_backup -> group:backup_operators -> group:domain_admins`
- **Hops:** 2
- **MITRE ATT&CK:** T1484 — Domain or Tenant Policy Modification (analog) (Privilege Escalation)
- **Why it matters:** Any discovered path terminating in SAP_ALL or Domain Admin equivalent access represents a full-compromise chokepoint — these are the paths defenders should prioritize breaking first.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

### Finding AP-002: user:mchen to group:domain_admins [HIGH]
- **Path:** `user:mchen -> group:helpdesk_admins -> group:backup_operators -> group:domain_admins`
- **Hops:** 3
- **MITRE ATT&CK:** T1078.003 — Valid Accounts: Local Accounts (Privilege Escalation)
- **Why it matters:** Escalation via nested group membership (e.g. Helpdesk -> Backup Operators -> effective Domain Admin rights) mirrors real-world AD attack paths commonly surfaced by BloodHound.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

### Finding AP-003: user:svc_backup to sap_auth:SAP_ALL [HIGH]
- **Path:** `user:svc_backup -> group:backup_operators -> group:domain_admins -> sap_auth:SAP_ALL`
- **Hops:** 3
- **MITRE ATT&CK:** T1078.003 — Valid Accounts: Local Accounts (Privilege Escalation)
- **Why it matters:** Escalation via nested group membership (e.g. Helpdesk -> Backup Operators -> effective Domain Admin rights) mirrors real-world AD attack paths commonly surfaced by BloodHound.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

### Finding AP-004: kgowda to group:domain_admins [HIGH]
- **Path:** `kgowda -> group:helpdesk_admins -> group:backup_operators -> group:domain_admins`
- **Hops:** 3
- **MITRE ATT&CK:** T1078.003 — Valid Accounts: Local Accounts (Privilege Escalation)
- **Why it matters:** Escalation via nested group membership (e.g. Helpdesk -> Backup Operators -> effective Domain Admin rights) mirrors real-world AD attack paths commonly surfaced by BloodHound.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

### Finding AP-005: user:mchen to sap_auth:SAP_ALL [HIGH]
- **Path:** `user:mchen -> group:helpdesk_admins -> group:backup_operators -> group:domain_admins -> sap_auth:SAP_ALL`
- **Hops:** 4
- **MITRE ATT&CK:** T1078.003 — Valid Accounts: Local Accounts (Privilege Escalation)
- **Why it matters:** Escalation via nested group membership (e.g. Helpdesk -> Backup Operators -> effective Domain Admin rights) mirrors real-world AD attack paths commonly surfaced by BloodHound.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

### Finding AP-006: kgowda to sap_auth:SAP_ALL [HIGH]
- **Path:** `kgowda -> group:helpdesk_admins -> group:backup_operators -> group:domain_admins -> sap_auth:SAP_ALL`
- **Hops:** 4
- **MITRE ATT&CK:** T1078.003 — Valid Accounts: Local Accounts (Privilege Escalation)
- **Why it matters:** Escalation via nested group membership (e.g. Helpdesk -> Backup Operators -> effective Domain Admin rights) mirrors real-world AD attack paths commonly surfaced by BloodHound.
- **Remediation:** Break the escalation chain at the shortest hop — remove the nested group grant or require just-in-time elevation (PAM/PIM) instead of standing membership.

## Section 2 — Segregation of Duties (SoD) Conflicts

### Finding SOD-001: Create Vendor + Approve Payment — user:jsmith [HIGH]
- **Rule:** SOD-001
- **Conflicting access:** sap_role:ZAP_VENDOR_CREATE, sap_role:ZAP_PAYMENT_APPROVE
- **Business risk:** A user who can both create a vendor master record and approve outgoing payments can create a fictitious vendor and pay themself or an accomplice. This is one of the highest-risk classic SoD conflicts in Accounts Payable.
- **Control framework:** SOX / COSO - Financial Reporting Controls
- **Remediation:** Remove one of the two conflicting roles, or if both are required for business reasons, implement a compensating control (mandatory dual-approval workflow + quarterly access review) and document the risk acceptance.

### Finding SOD-002: Create Purchase Order + Post Goods Receipt — user:rpatel [HIGH]
- **Rule:** SOD-002
- **Conflicting access:** sap_role:ZAP_PO_CREATE, sap_role:ZAP_GR_POST
- **Business risk:** A user who can both raise a purchase order and confirm goods receipt can order goods that never arrive (or arrive but are diverted) and still trigger the three-way-match payment process.
- **Control framework:** SOX / COSO - Procure-to-Pay Controls
- **Remediation:** Remove one of the two conflicting roles, or if both are required for business reasons, implement a compensating control (mandatory dual-approval workflow + quarterly access review) and document the risk acceptance.

## Section 3 — Prioritized Remediation Roadmap

| Priority | Finding | Action | Owner |
|---|---|---|---|
| P1 | AP path to group:domain_admins | Break shortest escalation hop | IAM Team |
| P2 | AP path to group:domain_admins | Break shortest escalation hop | IAM Team |
| P3 | AP path to sap_auth:SAP_ALL | Break shortest escalation hop | IAM Team |
| P4 | SOD-001 — user:jsmith | Revoke conflicting role or add compensating control | Process Owner |
| P5 | SOD-002 — user:rpatel | Revoke conflicting role or add compensating control | Process Owner |