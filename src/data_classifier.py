#!/usr/bin/env python3
"""
Data Classification Engine
Defines sensitive data patterns and classification rules
aligned to PCI-DSS, HIPAA, and SOX requirements.
"""

import re

# Sensitive data patterns mapped to classification levels
DLP_PATTERNS = {
    "CRITICAL": {
        "Credit Card (Visa)": r"\b4[0-9]{12}(?:[0-9]{3})?\b",
        "Credit Card (Mastercard)": r"\b5[1-5][0-9]{14}\b",
        "Credit Card (Amex)": r"\b3[47][0-9]{13}\b",
        "Credit Card (formatted)": r"\b\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}\b",
        "US Social Security Number": r"\b\d{3}-\d{2}-\d{4}\b",
        "US Bank Account": r"\b[0-9]{8,17}\b(?=.*routing)",
        "IBAN": r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b",
    },
    "HIGH": {
        "Password in text": r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+",
        "API Key": r"(?i)(api[_-]?key|apikey)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{20,}['\"]?",
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*[A-Za-z0-9+/]{40}",
        "Private Key": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
        "Generic Secret": r"(?i)(secret|token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?",
    },
    "MEDIUM": {
        "Email Address": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "US Phone Number": r"\b(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        "IP Address": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        "Date of Birth": r"(?i)(dob|date.of.birth|born)\s*[=:]\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}",
        "US Passport": r"\b[A-Z]{1}[0-9]{8}\b",
    },
    "LOW": {
        "Internal Document Marker": r"(?i)(internal|confidential|proprietary|restricted)",
        "Employee ID": r"(?i)emp[loyee]*[-_]?id\s*[=:]\s*[A-Z0-9]{4,10}",
    }
}

SEVERITY_COLORS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵"
}

COMPLIANCE_MAPPING = {
    "Credit Card": ["PCI-DSS"],
    "Social Security Number": ["HIPAA", "SOX"],
    "Bank Account": ["SOX", "PCI-DSS"],
    "Password": ["SOX", "ISO-27001"],
    "API Key": ["SOX", "ISO-27001"],
    "Email Address": ["HIPAA", "GDPR"],
    "Date of Birth": ["HIPAA", "GDPR"],
}


def get_compliance_frameworks(data_type):
    for key, frameworks in COMPLIANCE_MAPPING.items():
        if key.lower() in data_type.lower():
            return frameworks
    return ["ISO-27001"]
