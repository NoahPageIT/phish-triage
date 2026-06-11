"""Optionally reuse ThreatTriage to score the domains/URLs found in the email.

Demonstrates tool composition: PhishTriage delegates indicator reputation to
the ThreatTriage engine instead of re-implementing it.
"""
import os
import sys


def _load_threattriage():
    try:
        import threattriage.triage as t
        return t
    except Exception:
        pass
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.normpath(os.path.join(here, "..", "..", "threat-triage")),
        os.environ.get("THREATTRIAGE_PATH", ""),
    ]
    for cand in candidates:
        if cand and os.path.isdir(cand):
            if cand not in sys.path:
                sys.path.insert(0, cand)
            try:
                import threattriage.triage as t
                return t
            except Exception:
                continue
    return None


def enrich(indicators, limit=6):
    t = _load_threattriage()
    if t is None:
        return {"available": False, "results": [],
                "note": "ThreatTriage not found - reputation skipped. "
                        "Set THREATTRIAGE_PATH to its folder to enable."}
    results = []
    for ind in list(indicators)[:limit]:
        try:
            results.append(t.triage(ind))
        except Exception:
            continue
    return {"available": True, "results": results}
