"""
IAM Attack Path & SoD Risk Analyzer
------------------------------------
CLI entry point. Loads an access graph, finds privilege-escalation
attack paths to critical access, checks for SAP-GRC-style Segregation
of Duties conflicts, and writes a GRC-style Markdown risk report.

Usage:
    python3 main.py --input sample_data/org_access.json --output report.md
"""

import argparse

from iam_graph import load_graph, find_attack_paths, get_user_direct_access
from sod_rules import check_sod_conflicts
from report_generator import generate_report


def main():
    parser = argparse.ArgumentParser(description="IAM Attack Path & SoD Risk Analyzer")
    parser.add_argument("--input", default="sample_data/org_access.json", help="Path to access graph JSON")
    parser.add_argument("--output", default="report.md", help="Path to write the Markdown risk report")
    args = parser.parse_args()

    print(f"[*] Loading access graph from {args.input} ...")
    g = load_graph(args.input)
    print(f"    {g.number_of_nodes()} entities, {g.number_of_edges()} relationships")

    print("[*] Searching for privilege-escalation attack paths ...")
    attack_paths = find_attack_paths(g)
    print(f"    {len(attack_paths)} path(s) found to critical access")

    print("[*] Checking Segregation of Duties (SoD) conflicts ...")
    user_access = get_user_direct_access(g)
    sod_findings = check_sod_conflicts(user_access)
    print(f"    {len(sod_findings)} conflict(s) found")

    print(f"[*] Writing report to {args.output} ...")
    generate_report(attack_paths, sod_findings, args.output)
    print("[+] Done.")


if __name__ == "__main__":
    main()
