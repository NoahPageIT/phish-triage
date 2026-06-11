"""Extract, defang, and sanity-check URLs in an email body."""
import re

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.I)
_HREF_RE = re.compile(r'href\s*=\s*["\']?(https?://[^"\'>\s]+)', re.I)
_ANCHOR_RE = re.compile(r'<a\b[^>]*?href\s*=\s*["\']?(https?://[^"\'>\s]+)[^>]*>(.*?)</a>', re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")


def extract_urls(data):
    text = data.get("text") or ""
    html = data.get("html") or ""
    urls = set()
    for m in _URL_RE.finditer(text):
        urls.add(_clean(m.group(0)))
    for m in _HREF_RE.finditer(html):
        urls.add(_clean(m.group(1)))
    for m in _URL_RE.finditer(_TAG_RE.sub(" ", html)):
        urls.add(_clean(m.group(0)))

    findings = []
    for m in _ANCHOR_RE.finditer(html):
        href_host = _host(m.group(1))
        shown = _TAG_RE.sub("", m.group(2)).strip()
        sm = _URL_RE.search(shown)
        if sm:
            shown_host = _host(sm.group(0))
            if shown_host and href_host and shown_host != href_host:
                findings.append({"title": "Link text mismatch", "severity": "high", "score": 12,
                                 "detail": "text shows %s, link goes to %s" % (shown_host, href_host)})

    domains = sorted({_host(u) for u in urls if _host(u)})
    return {"urls": sorted(urls), "domains": domains, "findings": findings}


def _clean(url):
    return url.rstrip(".,);:'\"")


def _host(url):
    m = re.match(r"https?://([^/:?#]+)", url, re.I)
    return m.group(1).lower() if m else ""


def defang(s):
    return (s.replace("https://", "hxxps://").replace("http://", "hxxp://")
             .replace(".", "[.]"))
