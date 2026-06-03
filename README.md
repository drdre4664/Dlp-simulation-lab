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
