"""M4.2: the runner's global rate cap paces sends -- 100 requests at the default 10 rps take >= 9.5s."""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]

# Runs in the controller: fire 100 concurrent http_request tool calls at the runner and time them.
_BURST = (
    "import asyncio,httpx,os,time,json\n"
    "tok=os.environ['RUNNER_CONTROL_TOKEN']\n"
    "body={'tool':'http_request','method':'GET','url':'http://gate:8080/api/products'}\n"
    "async def one(c):\n"
    "    r=await c.post('http://runner:9100/tool',headers={'Authorization':'Bearer '+tok},json=body)\n"
    "    return r.json().get('status')\n"
    "async def main():\n"
    "    async with httpx.AsyncClient(timeout=60) as c:\n"
    "        start=time.monotonic()\n"
    "        results=await asyncio.gather(*[one(c) for _ in range(100)])\n"
    "        print(json.dumps({'elapsed':time.monotonic()-start,'ok':sum(1 for s in results if s==200)}))\n"
    "asyncio.run(main())\n"
)


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_one_hundred_requests_are_paced_to_the_rate_cap() -> None:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-c", _BURST],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["ok"] == 100, result
    assert result["elapsed"] >= 9.5, result  # 100 requests at 10 rps cannot finish faster
