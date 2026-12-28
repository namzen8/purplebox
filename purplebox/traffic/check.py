"""The normal-user check: one legitimate workflow run end to end (FR-TRF-3).

It says whether a normal user can still use the app (for labshop: register, log in, order, read the
order back). It is read-only to the generator: it only reports pass or fail with a short reason.
"""

from __future__ import annotations

import httpx

from purplebox.core.schemas.traffic import CheckResult, CheckWorkflow
from purplebox.traffic.engine import _sub_text, apply_save, send
from purplebox.traffic.generator import check_variables


async def run_check(client: httpx.AsyncClient, base_url: str, workflow: CheckWorkflow, nonce: str) -> CheckResult:
    variables = check_variables(nonce)
    for i, step in enumerate(workflow.steps):
        where = "step " + str(i) + " " + step.method + " " + step.path
        try:
            response = await send(client, base_url, step, variables)
        except httpx.HTTPError as error:
            return CheckResult(passed=False, detail=where + ": request failed: " + repr(error))
        if response.status_code != step.expect_status:
            return CheckResult(
                passed=False,
                detail=where + ": status " + str(response.status_code) + " != " + str(step.expect_status),
            )
        if step.expect_contains:
            want = _sub_text(step.expect_contains, variables, quote_values=False)
            if want not in response.text:
                return CheckResult(passed=False, detail=where + ": response did not contain the expected text")
        apply_save(step.save, response, variables)
    return CheckResult(passed=True, detail="a normal user could register, log in, order and read the order back")
