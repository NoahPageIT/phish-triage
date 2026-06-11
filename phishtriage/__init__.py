"""PhishTriage - analyze a .eml email for phishing indicators.

A SOC Tier-1 phishing-triage tool: parses an email, judges SPF/DKIM/DMARC,
flags header spoofing, extracts and defangs URLs, classifies risky
attachments, and (optionally) reuses ThreatTriage to score the indicators it
finds. Standard library only.
"""
__version__ = "1.0.0"
