# Data Loss Prevention (DLP) Simulation Lab

## Overview
A production-grade Data Loss Prevention simulation demonstrating enterprise DLP
capabilities used in regulated financial environments. Detects, classifies, and
blocks sensitive data exfiltration across files, network traffic, and cloud storage —
aligned to PCI-DSS, HIPAA, and SOX compliance requirements.

## What It Does
1. **Discovers** sensitive data across files and content (PAN, SSN, PII, credentials)
2. **Classifies** data by sensitivity level (CRITICAL, HIGH, MEDIUM, LOW)
3. **Detects** policy violations and exfiltration attempts
4. **Blocks** unauthorized transmission of sensitive data
5. **Reports** DLP incidents with full audit trail

## Data Classification Levels

| Level | Data Types | Action |
|-------|-----------|--------|
| CRITICAL | Credit cards, SSNs, bank accounts | Block + Alert + Investigate |
| HIGH | Passwords, API keys, private keys | Block + Alert |
| MEDIUM | Email addresses, phone numbers, IP addresses | Log + Alert |
| LOW | Internal document markers | Log only |

## DLP Scenarios Covered
- **Endpoint DLP** — Scanning files for sensitive data before transmission
- **Email DLP** — Detecting sensitive content in outbound emails
- **Cloud DLP** — Scanning S3 buckets for sensitive data exposure
- **Network DLP** — Detecting sensitive data in HTTP payloads

## Repository Structure
```
dlp-simulation-lab/
├── src/
│   ├── dlp_engine.py         # Core DLP detection engine
│   ├── data_classifier.py    # Data classification rules
│   ├── dlp_monitor.py        # Real-time monitoring simulation
│   └── cloud_dlp_scanner.py  # S3 bucket sensitive data scanner
├── sample-data/
│   ├── clean-document.txt    # Document with no sensitive data
│   ├── pii-document.txt      # Document with PII data
│   └── financial-report.txt  # Document with financial data
├── incident-reports/
│   └── DLP-INC001.md         # Sample DLP incident report
└── docs/
    ├── dlp-policy.md         # Enterprise DLP policy framework
    └── compliance-mapping.md # PCI-DSS, HIPAA, SOX mapping
```

## Skills Demonstrated
- DLP policy design and implementation
- Sensitive data discovery and classification
- Regular expression pattern matching for PII/PAN
- Incident triage and response
- Compliance frameworks (PCI-DSS, HIPAA, SOX)
- Python security automation
- Cloud storage security scanning
- Audit logging and reporting

---

## Lessons Learned

### What DLP Solves That SIEM and SOAR Cannot
SIEM and SOAR detect threats coming in — brute force, malware, lateral movement. DLP catches sensitive data going out. An employee emailing a spreadsheet with customer SSNs, a developer committing AWS keys to GitHub, a contractor uploading financial records to a personal drive — these are data loss events, not intrusion events. DLP is the control that stops breaches from becoming regulatory violations.

### Two-File Architecture — Separation of Concerns
The lab separates pattern definitions from enforcement logic:
- `data_classifier.py` — defines what is sensitive (regex patterns per severity level)
- `dlp_engine.py` — does the scanning, policy evaluation, and reporting

This mirrors how enterprise DLP platforms work. The policy library (what's sensitive) is maintained separately from the enforcement engine (what to do about it). Security teams update patterns without touching engine code.

### Regex Is the Core Detection Mechanism
Every sensitive data type is defined as a regular expression pattern. Credit card numbers, SSNs, AWS access keys, passwords in config files — all detected by pattern matching against content. This is the same approach used by enterprise DLP tools like Symantec DLP, Microsoft Purview, and Forcepoint. The quality of detection is only as good as the patterns — a weak regex means missed detections.

### AWS Access Key Pattern — `AKIA` Prefix
AWS access keys always start with `AKIA` — that's a fixed prefix AWS uses for all long-term IAM access keys. The regex `AKIA[0-9A-Z]{16}` catches any exposed AWS credential with 100% precision. This is why committing keys to GitHub is so dangerous — automated scanners find them within seconds.

### Policy Enforcement — BLOCK vs ALERT vs LOG
The engine uses a severity hierarchy for policy decisions:
- CRITICAL or HIGH found → **BLOCK** — transmission stopped entirely, one finding is enough
- MEDIUM only → **ALERT** — logged and flagged, not blocked
- LOW only → **LOG** — recorded for audit trail

One CRITICAL finding overrides everything else. The `financial-report.txt` file had an IBAN (CRITICAL), API keys and passwords (HIGH), email and IP (MEDIUM) — it was blocked the moment the IBAN was detected.

### Masking — Logging Without Exposing
The `mask_sensitive()` function shows the first 2 and last 2 characters of a match — enough to confirm what was found without writing the full sensitive value into the log. Example: `4532-1234-5678-9012` becomes `45**************12`. This is critical in real DLP systems — you need evidence of what was detected, but the detection log itself must not become a secondary exposure risk.

### Compliance Mapping — Why It Matters
Every data type maps to a compliance framework:
- Credit cards → PCI-DSS (Payment Card Industry)
- SSNs → HIPAA + SOX
- Email + DOB → HIPAA + GDPR
- API keys + Passwords → SOX + ISO-27001

When the engine blocks a file, it tells you exactly which regulation would have been violated. In a regulated environment like banking, this is what the compliance team and legal team need to see in the incident report.
