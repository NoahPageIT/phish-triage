"""Classify email attachments by delivery risk."""

_EXEC = {"exe", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs",
         "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "reg", "lnk", "msc"}
_MACRO = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "xlsb"}
_ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "iso", "img", "cab", "ace", "vhd"}
_SCRIPTDOC = {"html", "htm", "shtml", "mht", "mhtml", "svg"}
_SAFE_LOOKING = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "jpg", "jpeg",
                 "png", "txt", "invoice", "receipt", "scan"}


def analyze_attachments(data):
    findings = []
    for a in data.get("attachments", []):
        name = a["filename"]
        parts = name.lower().rsplit(".", 2)
        ext = parts[-1] if len(parts) >= 2 else ""

        if len(parts) >= 3 and parts[-2] in _SAFE_LOOKING and ext in (_EXEC | _SCRIPTDOC):
            findings.append(_f(name, "high", 25,
                              "double extension '.%s.%s' - disguised payload" % (parts[-2], ext)))
            continue
        if ext in _EXEC:
            findings.append(_f(name, "high", 30, "executable / script attachment (.%s)" % ext))
        elif ext in _SCRIPTDOC:
            findings.append(_f(name, "high", 22,
                              "HTML/script attachment - common HTML-smuggling lure (.%s)" % ext))
        elif ext in _MACRO:
            findings.append(_f(name, "high", 20, "macro-enabled Office document (.%s)" % ext))
        elif ext in _ARCHIVE:
            findings.append(_f(name, "med", 12, "archive - may conceal a payload (.%s)" % ext))
    return findings


def _f(title, severity, score, detail):
    return {"title": title, "severity": severity, "score": score, "detail": detail}
