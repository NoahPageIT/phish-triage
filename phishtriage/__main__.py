"""CLI entry point: analyze a .eml email for phishing indicators."""
import argparse
import os
import sys
from .analyze import analyze
from . import report

_EXIT = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 3}


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="phishtriage",
        description="Analyze a .eml email for phishing indicators (SOC Tier-1 triage).")
    p.add_argument("email", help="path to a .eml file, or - to read from stdin")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.add_argument("--html", metavar="FILE", help="write an HTML report to FILE")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--no-reputation", action="store_true",
                   help="skip ThreatTriage URL/domain reputation (offline / faster)")
    args = p.parse_args(argv)

    if args.email == "-":
        raw = sys.stdin.buffer.read()
    else:
        if not os.path.isfile(args.email):
            print("No such file: %s" % args.email)
            return 2
        with open(args.email, "rb") as fh:
            raw = fh.read()

    rep = analyze(raw, do_reputation=not args.no_reputation)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(report.render_html(rep))
        print("Wrote HTML report to %s" % args.html)

    if args.json:
        print(report.render_json(rep))
    else:
        color = not args.no_color
        if color and os.name == "nt":
            os.system("")  # enable ANSI escape processing on Windows terminals
        print(report.render_terminal(rep, color=color))

    return _EXIT.get(rep["verdict"], 0)


if __name__ == "__main__":
    sys.exit(main())
