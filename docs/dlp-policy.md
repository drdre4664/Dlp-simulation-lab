# Enterprise DLP Policy Framework

## Purpose
Define controls to prevent unauthorized disclosure of sensitive data
in accordance with PCI-DSS, HIPAA, SOX, and GDPR requirements.

---

## Data Classification Policy

### CRITICAL — Blocked automatically
- Payment card numbers (PAN)
- Social Security Numbers (SSN)
- Bank account numbers
- Authentication credentials

### HIGH — Blocked + Analyst review required
- Passwords and API keys
- Private cryptographic keys
- AWS/cloud access credentials

### MEDIUM — Logged + Manager alert
- Email addresses
- Phone numbers
- IP addresses
- Dates of birth

### LOW — Logged for audit
- Internal document markers
- Employee IDs

---

## Enforcement Channels
- **Email DLP** — Scan all outbound emails and attachments
- **Endpoint DLP** — Monitor file transfers, USB, cloud uploads
- **Network DLP** — Inspect HTTP/HTTPS traffic at proxy
- **Cloud DLP** — Scan S3 buckets and cloud storage

---

## Incident Response Workflow
1. DLP engine detects policy violation
2. Transmission blocked (CRITICAL/HIGH) or logged (MEDIUM/LOW)
3. Alert sent to DLP analyst within 5 minutes
4. Analyst triages within 30 minutes
5. Incident report created within 2 hours
6. Manager notified for CRITICAL findings
7. Legal/Compliance notified if breach confirmed

---

## Compliance Mapping

| Regulation | Requirement | DLP Control |
|-----------|-------------|-------------|
| PCI-DSS 3.4 | Mask PAN when displayed | CRITICAL classification + block |
| PCI-DSS 12.10 | Incident response plan | DLP incident workflow |
| HIPAA 164.312 | Technical safeguards for PHI | MEDIUM+ classification |
| SOX 302/404 | Financial data integrity | HIGH classification for credentials |
| GDPR Art.32 | Security of processing | All PII classification |
