# DLP Incident Report — DLP-INC001
## Sensitive Data Exfiltration Attempt Blocked

**Date:** 2026-06-03
**Analyst:** Idris Junaid
**Severity:** CRITICAL
**Status:** Blocked — Under Investigation

---

## Executive Summary
DLP engine detected and blocked an outbound email containing unmasked credit card
numbers and customer SSNs. The transmission originated from an internal employee
workstation and was destined for an external Gmail address. Content was intercepted
before leaving the corporate network.

---

## Incident Timeline

| Time | Event |
|------|-------|
| 09:14:22 | Employee composed outbound email with attachment |
| 09:14:35 | DLP engine scanned email content and attachment |
| 09:14:35 | CRITICAL — Credit card PAN detected (3 instances) |
| 09:14:35 | CRITICAL — SSN detected (2 instances) |
| 09:14:35 | Email transmission BLOCKED |
| 09:14:36 | Alert sent to DLP analyst and manager |
| 09:15:00 | Analyst began investigation |
| 09:45:00 | Employee interviewed — accidental data inclusion confirmed |

---

## Sensitive Data Detected

| Data Type | Severity | Count | Compliance Impact |
|-----------|----------|-------|------------------|
| Credit Card (Visa) | CRITICAL | 3 | PCI-DSS |
| US Social Security Number | CRITICAL | 2 | HIPAA, SOX |
| Email Address | MEDIUM | 5 | GDPR, HIPAA |

---

## Source Analysis
- **User:** jsmith@wellsfargo.com
- **Workstation:** WS-CHARLOTTE-0142
- **Destination:** external-vendor@gmail.com
- **Attachment:** customer-data-export.xlsx
- **Intent:** Accidental — employee was sending quarterly report

---

## Root Cause
Employee exported customer data from CRM system without applying data masking.
Standard operating procedure requires masked exports for external sharing.
Employee was unaware of the masking requirement.

---

## Containment Actions
1. Email transmission blocked by DLP engine automatically
2. Employee account flagged for review
3. Manager notified within 15 minutes
4. No data left the organization

---

## Remediation Recommendations
1. Mandatory DLP awareness training for all staff handling customer data
2. Implement automatic data masking in CRM export function
3. Restrict external email attachments containing PII to approved recipients only
4. Add warning banner when composing emails with external recipients

---

## Lessons Learned
- Automated DLP blocking prevented what would have been a reportable data breach
- Training gap identified — employee was unaware of masking requirements
- CRM system should enforce masking at the export level, not rely on user knowledge
