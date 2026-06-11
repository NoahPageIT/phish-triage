"""Judge email authentication (SPF/DKIM/DMARC) and header-spoofing anomalies.

We read the Authentication-Results the receiving server stamped - exactly what
a SOC analyst inspects - rather than re-running DKIM crypto.
"""
import re


def analyze_auth(data):
    blob = " ".join(data.get("auth_results", []) + data.get("received_spf", []))
    spf = _first(blob, "spf")
    dkim = _first(blob, "dkim")
    dmarc = _first(blob, "dmarc")

    findings = []
    findings += _judge("SPF", spf, {"fail": 20, "softfail": 12, "neutral": 6, "none": 6, None: 5})
    findings += _judge("DKIM", dkim, {"fail": 15, "none": 6, None: 5})
    findings += _judge("DMARC", dmarc, {"fail": 25, "none": 10, None: 8})

    fd = data["from"]["domain"]
    rp = data["return_path"]["domain"]
    rt = data["reply_to"]["domain"]
    if fd and rp and fd != rp:
        findings.append(_f("From / Return-Path mismatch", "high", 15,
                           "From @%s but envelope sender @%s" % (fd, rp)))
    if rt and fd and rt != fd:
        findings.append(_f("Reply-To differs from From", "med", 10,
                           "replies route to @%s, not @%s" % (rt, fd)))

    name = data["from"]["name"] or ""
    m = re.search(r"[\w.+-]+@[\w.-]+\.\w+", name)
    if m and fd:
        spoof_dom = m.group(0).split("@")[-1].lower()
        if spoof_dom != fd:
            findings.append(_f("Display-name spoofing", "high", 15,
                               "shows '%s' but real sender is @%s" % (m.group(0), fd)))

    return {"spf": spf, "dkim": dkim, "dmarc": dmarc, "findings": findings}


def _first(blob, mech):
    m = re.search(mech + r"\s*=\s*(\w+)", blob, re.I)
    return m.group(1).lower() if m else None


def _judge(name, result, weights):
    if result == "pass":
        return []
    score = weights.get(result, weights.get(None, 0))
    detail = ("no %s result present" % name) if result is None else ("%s %s" % (name, result))
    sev = "high" if score >= 15 else "med" if score >= 8 else "low"
    return [_f(name, sev, score, detail)]


def _f(title, severity, score, detail):
    return {"title": title, "severity": severity, "score": score, "detail": detail}
