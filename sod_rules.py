"""
Segregation of Duties (SoD) rule set.

Modeled on the kind of rule logic SAP GRC Access Control ships with
(e.g. GRC's default ruleset for Finance/Procurement conflicts).
Each rule defines two "conflicting" access points that should never
be held by the same user, plus why it matters and which control
framework it maps to.
"""

from dataclasses import dataclass


@dataclass
class SoDRule:
    rule_id: str
    name: str
    access_a: str
    access_b: str
    business_risk: str
    control_framework: str  # e.g. COSO, SOX, ISO 27001


SOD_RULES = [
    SoDRule(
        rule_id="SOD-001",
        name="Create Vendor + Approve Payment",
        access_a="sap_role:ZAP_VENDOR_CREATE",
        access_b="sap_role:ZAP_PAYMENT_APPROVE",
        business_risk=(
            "A user who can both create a vendor master record and approve "
            "outgoing payments can create a fictitious vendor and pay themself "
            "or an accomplice. This is one of the highest-risk classic SoD "
            "conflicts in Accounts Payable."
        ),
        control_framework="SOX / COSO - Financial Reporting Controls",
    ),
    SoDRule(
        rule_id="SOD-002",
        name="Create Purchase Order + Post Goods Receipt",
        access_a="sap_role:ZAP_PO_CREATE",
        access_b="sap_role:ZAP_GR_POST",
        business_risk=(
            "A user who can both raise a purchase order and confirm goods "
            "receipt can order goods that never arrive (or arrive but are "
            "diverted) and still trigger the three-way-match payment process."
        ),
        control_framework="SOX / COSO - Procure-to-Pay Controls",
    ),
]


def check_sod_conflicts(user_access: dict) -> list:
    """
    user_access: { user_id: set(access_ids) }
    Returns a list of dicts describing each conflict found.
    """
    findings = []
    for user_id, access_set in user_access.items():
        for rule in SOD_RULES:
            if rule.access_a in access_set and rule.access_b in access_set:
                findings.append(
                    {
                        "user": user_id,
                        "rule_id": rule.rule_id,
                        "rule_name": rule.name,
                        "conflicting_access": [rule.access_a, rule.access_b],
                        "business_risk": rule.business_risk,
                        "control_framework": rule.control_framework,
                    }
                )
    return findings
