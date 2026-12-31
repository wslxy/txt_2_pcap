"""Local hints about potentially identifying fields. Never return matched values."""
from __future__ import annotations

import re

# Only these human-readable labels may enter a shareable summary. Detection is
# deliberately separate from redaction: the exporter never copies free text.
_SENSITIVE = {
    "身份凭据": rb"(?:proxy-)?authorization|(?:x[-_])?api[-_]?key|(?:access[-_]?|refresh[-_]?|auth[-_]?)?token|client[-_]?secret",
    "Cookie": rb"(?:set-)?cookie|session(?:[-_]?(?:id|key))?",
    "密码字段": rb"pass(?:word|wd|code|phrase)|pwd",
}
_PATTERNS = {
    label: re.compile(rb'''(?<![a-z0-9])(?:''' + keys + rb''')["'\\ \t]{0,8}[:=]''', re.I)
    for label, keys in _SENSITIVE.items()
}
_PATTERNS.update({
    "邮箱": re.compile(rb"@[a-zA-Z0-9.-]{1,128}\.[a-zA-Z]{2,24}\b"),
    "手机号码": re.compile(rb"(?<![0-9])1[3-9][0-9]{9}(?![0-9])"),
})
CATEGORIES = frozenset(_PATTERNS)


def sensitive_categories(data: bytes) -> list[str]:
    """Recognize common HTTP, query, form and JSON keys, including escaped JSON."""
    return [label for label, pattern in _PATTERNS.items() if pattern.search(data)]
