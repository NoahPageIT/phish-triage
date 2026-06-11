# PhishTriage

A SOC Tier-1 **phishing-triage** tool. Point it at a reported `.eml` and it does
what an analyst does on the daily phishing queue: reads the authentication
results, hunts for sender spoofing, pulls apart the URLs and attachments, and
returns a scored CLEAN / SUSPICIOUS / MALICIOUS verdict.

It reuses [ThreatTriage](https://github.com/NoahPageIT/threat-triage) to score
the domains and IPs it extracts - so reputation lookups come from the same
engine, not a re-implementation.

Mapped to **MITRE ATT&CK T1566 - Phishing**. Standard library only, no install.

## What it checks

| Area | Checks |
|------|--------|
| **Authentication** | SPF / DKIM / DMARC results (as stamped by the receiving server) |
| **Sender spoofing** | From vs Return-Path mismatch, Reply-To mismatch, display-name spoofing (e.g. `security@microsoft.com` shown but real sender `@micros0ft.com`) |
| **URLs** | extracts every link, **defangs** them for safe handling, flags anchor-text/href mismatches |
| **Attachments** | executables/scripts, HTML-smuggling lures, macro-enabled Office docs, archives, double extensions - with SHA-256 for pivoting |
| **Lure language** | urgency / credential-harvest phrasing |
| **Reputation** | runs the extracted domains and IPs through ThreatTriage |

Every signal carries a weight; the weights sum to a 0-100 risk score
(`>=70` MALICIOUS, `>=40` SUSPICIOUS).

## Usage

```bash
python -m phishtriage samples/phishing_sample.eml
```

On Windows you can use the launcher:

```bat
phish samples\phishing_sample.eml
phish report.eml --html out.html      REM also write an HTML report
phish report.eml --json               REM machine-readable, SOAR-friendly
phish report.eml --no-reputation      REM offline / faster, skip ThreatTriage
```

Read from stdin with `-`:

```bash
cat suspicious.eml | python -m phishtriage -
```

**Exit codes** (SOAR-friendly): `0` clean, `1` suspicious, `3` malicious.

## Example

```
  PhishTriage  ::  Unusual sign-in activity - verify your account immediately
  ------------------------------------------------------------
  Verdict:  MALICIOUS    Risk: 100/100  [########################]
  ------------------------------------------------------------
  From:        Microsoft Account Team <security@microsoft.com> <alerts@micros0ft.com>
  Return-Path: bounce@mailgun-spoof.ru
  Reply-To:    recovery@account-verify.ru
  Auth:        SPF fail   DKIM none   DMARC fail
  ------------------------------------------------------------
  FINDINGS
    * DMARC                       DMARC fail
    * Account_Verification.html   HTML/script attachment - common HTML-smuggling lure
    * SPF                         SPF fail
    * From / Return-Path mismatch From @micros0ft.com but envelope sender @mailgun-spoof.ru
    * Display-name spoofing       shows 'security@microsoft.com' but real sender is @micros0ft.com
    * Link text mismatch          text shows account.microsoft.com, link goes to secure-login.account-verify.ru
    * Reply-To differs from From  replies route to @account-verify.ru, not @micros0ft.com
    * Lure language               phrases: click here, confirm your, immediately, password, ...
  ------------------------------------------------------------
  URLS (defanged)
     hxxp://secure-login[.]account-verify[.]ru/verify?id=8842
     hxxps://account[.]microsoft[.]com/security
  ATTACHMENTS
     Account_Verification.html  (text/html, 160 bytes)
        sha256: b261fb2532ee2b59e00fc0ea425003817a6cbe010772af819ca572c6d593d51f
```

## How the ThreatTriage reuse works

PhishTriage imports `threattriage.triage` if it is installed or sitting beside
this repo. Point it explicitly with an environment variable if it lives
elsewhere:

```bash
set THREATTRIAGE_PATH=C:\path\to\threat-triage    REM Windows
export THREATTRIAGE_PATH=/path/to/threat-triage   # macOS / Linux
```

To unlock the richer reputation sources (VirusTotal, AbuseIPDB, OTX, ThreatFox),
add their free API keys to ThreatTriage's `.env` - PhishTriage inherits them.
Without keys it still uses the no-key sources (GreyNoise, ISC SANS, GeoIP).

## Companion projects

Part of an end-to-end SOC toolkit:
[ThreatTriage](https://github.com/NoahPageIT/threat-triage) (IOC enrichment) -
[Argus SIEM](https://github.com/NoahPageIT/argus-siem) -
[Splunk SOC Lab](https://github.com/NoahPageIT/splunk-soc-lab) -
[Sigma Detections](https://github.com/NoahPageIT/sigma-detections).

> Defensive tooling. Analyze only mail you are authorized to inspect.
