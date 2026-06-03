#!/usr/bin/env python3
"""
DLP Engine — Core Data Loss Prevention Detection
Scans content for sensitive data patterns, classifies findings,
enforces policies, and generates incident reports.
"""

import re
import os
import json
from datetime import datetime
from data_classifier import DLP_PATTERNS, SEVERITY_COLORS, get_compliance_frameworks


def scan_content(content, source="unknown"):
    findings = []
    for severity, patterns in DLP_PATTERNS.items():
        for data_type, pattern in patterns.items():
            matches = re.findall(pattern, content)
            if matches:
                masked = [mask_sensitive(str(m)) for m in matches]
                findings.append({
                    "severity": severity,
                    "data_type": data_type,
                    "match_count": len(matches),
                    "masked_samples": masked[:3],
                    "compliance": get_compliance_frameworks(data_type),
                    "source": source
                })
    return findings


def mask_sensitive(value):
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def evaluate_policy(findings):
    if not findings:
        return "ALLOW", "No sensitive data detected"

    severities = [f["severity"] for f in findings]

    if "CRITICAL" in severities:
        return "BLOCK", "CRITICAL sensitive data detected — transmission blocked"
    elif "HIGH" in severities:
        return "BLOCK", "HIGH severity sensitive data detected — transmission blocked"
    elif "MEDIUM" in severities:
        return "ALERT", "MEDIUM sensitivity data detected — logged and alerted"
    else:
        return "LOG", "LOW sensitivity markers detected — logged for audit"


def scan_file(filepath):
    try:
        with open(filepath, "r", errors="ignore") as f:
            content = f.read()
        return scan_content(content, source=filepath)
    except Exception as e:
        return [{"error": str(e)}]


def scan_directory(directory):
    all_findings = {}
    for root, dirs, files in os.walk(directory):
        for filename in files:
            filepath = os.path.join(root, filename)
            findings = scan_file(filepath)
            if findings:
                all_findings[filepath] = findings
    return all_findings


def generate_dlp_report(findings, source, action, reason):
    report = []
    report.append("=" * 60)
    report.append(f"DLP SCAN REPORT")
    report.append(f"Timestamp : {datetime.now().strftime('%Y-%m-%dT%H:%M:%SZ')}")
    report.append(f"Source    : {source}")
    report.append(f"Action    : {action}")
    report.append(f"Reason    : {reason}")
    report.append("=" * 60)

    if not findings:
        report.append("\n✓ No sensitive data detected — content is clean")
    else:
        report.append(f"\n{len(findings)} sensitive data type(s) detected:\n")
        for f in findings:
            icon = SEVERITY_COLORS.get(f["severity"], "⚪")
            report.append(f"  {icon} [{f['severity']}] {f['data_type']}")
            report.append(f"     Matches    : {f['match_count']}")
            report.append(f"     Samples    : {', '.join(f['masked_samples'])}")
            report.append(f"     Compliance : {', '.join(f['compliance'])}")
            report.append("")

    report.append("=" * 60)
    return "\n".join(report)


def run():
    print("\n" + "=" * 60)
    print(" DLP ENGINE — Enterprise Data Loss Prevention")
    print("=" * 60 + "\n")

    test_cases = [
        {
            "name": "Clean Document",
            "content": "Q3 sales performance exceeded targets by 12%. Team morale is high.",
            "source": "email_outbound"
        },
        {
            "name": "Document with Credit Card",
            "content": "Please process payment for card 4532-1234-5678-9012 exp 12/26 CVV 123.",
            "source": "email_outbound"
        },
        {
            "name": "Document with PII",
            "content": "Customer John Smith SSN: 123-45-6789, DOB: 01/15/1985, email: john@example.com",
            "source": "file_upload"
        },
        {
            "name": "Document with Credentials",
            "content": "DB config: password=SuperSecret123 api_key=sk_live_abc123xyz789def456",
            "source": "code_commit"
        },
        {
            "name": "AWS Keys Exposed",
            "content": "Access key: AKIAIOSFODNN7EXAMPLE found in config file.",
            "source": "code_repository"
        },
    ]

    for i, test in enumerate(test_cases, 1):
        print(f"[Test {i}] {test['name']}")
        print(f"  Source  : {test['source']}")
        print(f"  Content : {test['content'][:60]}...")
        print()

        findings = scan_content(test["content"], test["source"])
        action, reason = evaluate_policy(findings)

        print(generate_dlp_report(findings, test["source"], action, reason))
        print()

    # Scan sample data directory
    print("\n[Directory Scan] Scanning sample-data/ folder...")
    print("-" * 40)
    dir_findings = scan_directory("sample-data")
    if dir_findings:
        for filepath, findings in dir_findings.items():
            action, reason = evaluate_policy(findings)
            print(f"\n  File: {filepath}")
            print(f"  Action: {action} — {reason}")
            for f in findings:
                icon = SEVERITY_COLORS.get(f["severity"], "⚪")
                print(f"  {icon} [{f['severity']}] {f['data_type']} ({f['match_count']} match(es))")
    else:
        print("  No sensitive data found in sample-data/")

    print("\n" + "=" * 60)
    print(" DLP Engine Demo Complete")
    print(" Key Takeaway: Sensitive data detected BEFORE it leaves")
    print(" the organization — preventing breaches, not just logging them")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()
