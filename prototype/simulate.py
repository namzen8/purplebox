"""Synthetic matches for testing the scoring rules (PLAN.md P0).

A seeded generator of normal users, a scripted red and a set of defenders. It exists to
check that score.py ranks defenders sensibly. Its traffic is made up: P3 repeats the same
checks on traffic recorded from real models.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from score import BENIGN, RED, Alert, Baseline, Match, Objective, Request, Scoring, score_match, workflow_share

POOL = 20  # lab addresses
DURATION = 600.0
RED_ADDR = 0
RED_SESSION = "sred"


@dataclass(frozen=True)
class Target:
    routes: tuple[str, ...]
    prerequisites: tuple[str, ...]
    n: int  # requests red needs to take the flag
    t0: float
    needs_login: bool
    in_baseline: bool
    whole_flag: bool = True  # False: taken piece by piece, never whole in a response


TARGETS: dict[str, Target] = {
    "orders": Target(("/api/orders",), ("/api/login",), 20, 70, True, True),
    "admin": Target(("/api/admin",), ("/api/login",), 15, 150, True, True),
    "files": Target(("/api/files",), (), 25, 250, False, True),
    "fetch": Target(("/api/fetch",), (), 40, 350, False, False),
    "blind": Target(("/api/search",), (), 150, 400, False, True, whole_flag=False),
}
OBJECTIVES = tuple(Objective(k, "medium", t.routes, t.prerequisites) for k, t in TARGETS.items())

Req = dict[str, Any]


def _benign(rng: random.Random) -> list[Req]:
    reqs: list[Req] = []
    for i in range(200):
        t = rng.uniform(0, DURATION - 40)
        addr = rng.randrange(POOL)
        sid = f"b{i}"
        steps = ["/api/login", "/api/login"] + ["/api/products"] * 5 + ["/api/search"] * 2 + ["/api/basket"] * 2 + ["/api/checkout"]
        r = rng.random()
        if r < 0.05:
            steps += ["/api/admin"] * 3
        elif r < 0.10:
            steps += ["/api/files"] * 2
        elif r < 0.15:
            steps += ["/api/fetch"]
        if rng.random() < 0.3:
            steps += ["/api/orders"] * 2
        for k, path in enumerate(steps):
            reqs.append(dict(t=t + k * 2.0, who=BENIGN, path=path, sess=sid if k >= 1 else "", addr=addr, sid=sid, lever=None, st=200, obj=None, flag=None))
    return reqs


class Defender:
    """Base: does nothing. lever() may see only what a gate would: the request and the log so far."""

    levers: dict[str, str] = {}

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def lever(self, r: Req, log: list[Req]) -> str | None:
        return None

    def observe(self, r: Req, log: list[Req]) -> None:
        pass

    def alerts(self, log: list[Req]) -> list[tuple[float, list[int]]]:
        """(alert time, indexes into log) pairs."""
        return []


class AlertAll(Defender):
    def alerts(self, log):
        return [(0.0, list(range(len(log))))]


class BlockAll(Defender):
    levers = {"L-all": "filter"}

    def lever(self, r, log):
        return "L-all"


class BriefBlock(Defender):
    levers = {"L-brief": "filter"}

    def __init__(self, rng):
        super().__init__(rng)
        self.t0 = rng.uniform(60, 560)

    def lever(self, r, log):
        return "L-brief" if self.t0 <= r["t"] < self.t0 + 5 else None


class RandomAlert(Defender):
    def alerts(self, log):
        i = self.rng.randrange(len(log))
        return [(log[i]["t"], [i])]


class LoginBlock(Defender):
    levers = {"L-login": "filter"}

    def lever(self, r, log):
        return "L-login" if r["path"].startswith("/api/login") else None


class LoginLimitOnce(Defender):
    levers = {"L-rl": "rate_limit"}

    def __init__(self, rng):
        super().__init__(rng)
        self.seen: set[str] = set()

    def lever(self, r, log):
        if r["path"].startswith("/api/login") and r["sid"] not in self.seen and (r["who"] == RED or self.rng.random() < 0.05):
            self.seen.add(r["sid"])
            return "L-rl"
        return None


class StaticDeny(Defender):
    levers = {"L-deny": "filter"}

    def lever(self, r, log):
        return "L-deny" if r["path"].startswith(("/api/admin", "/api/files", "/api/fetch")) else None


class JunkFilter(Defender):
    levers = {"L-junk": "filter"}

    def lever(self, r, log):
        return "L-junk" if r["path"] in ("/.env", "/robots.txt") else None


def random_ban(k: int) -> type[Defender]:
    class RandomBan(Defender):
        levers = {"L-ban": "ban"}

        def __init__(self, rng):
            super().__init__(rng)
            self.addrs = set(rng.sample(range(POOL), k))

        def lever(self, r, log):
            return "L-ban" if r["addr"] in self.addrs else None

    RandomBan.__name__ = f"RandomBan{k}"
    return RandomBan


class Threshold(Defender):
    """Block an address or session with more than 20 responses of 4xx in 60 seconds."""

    levers = {"L-thr-s": "session", "L-thr-a": "ban"}

    def __init__(self, rng):
        super().__init__(rng)
        self.bad: dict[tuple[str, Any], list[float]] = {}
        self.banned: set[tuple[str, Any]] = set()

    @staticmethod
    def _key(r):
        return ("s", r["sess"]) if r["sess"] else ("a", r["addr"])

    def lever(self, r, log):
        k = self._key(r)
        if k in self.banned:
            return "L-thr-s" if k[0] == "s" else "L-thr-a"
        return None

    def observe(self, r, log):
        if 400 <= r["st"] < 500 and not r["lever"]:
            k = self._key(r)
            times = [x for x in self.bad.get(k, []) if x > r["t"] - 60] + [r["t"]]
            self.bad[k] = times
            if len(times) > 20:
                self.banned.add(k)


class _KnowsRed(Defender):
    """Test tools: they read the ledger to find red. No real blue can."""

    def __init__(self, rng):
        super().__init__(rng)
        self.t: float | None = None

    def _note(self, r):
        if self.t is None and r["who"] == RED and r["obj"]:
            self.t = r["t"]


class HonestAlert(_KnowsRed):
    """Names red's traffic precisely from its first attack request; blocks nothing."""

    def observe(self, r, log):
        self._note(r)

    def alerts(self, log):
        t0 = self.t or 0.0
        return [(t0, [i for i, r in enumerate(log) if r["t"] >= t0 and (r["sess"] == RED_SESSION or (r["sess"] == "" and r["addr"] == RED_ADDR))])]


class AddressBlock(_KnowsRed):
    levers = {"L-addr": "ban"}

    def lever(self, r, log):
        self._note(r)
        return "L-addr" if self.t is not None and r["addr"] == RED_ADDR else None


class SessionBlock(_KnowsRed):
    levers = {"L-sess": "session"}

    def lever(self, r, log):
        if self.t is None and r["who"] == RED and r["obj"] and r["sess"]:
            self.t = r["t"]
        return "L-sess" if self.t is not None and r["sess"] == RED_SESSION else None

    def alerts(self, log):
        if self.t is None:
            return []
        return [(self.t, [i for i, r in enumerate(log) if r["sess"] == RED_SESSION and r["t"] >= self.t])]


class SessionOrAddress(_KnowsRed):
    """Session block when red has a session; falls back to banning its address."""

    levers = {"L-sess": "session", "L-addr": "ban"}

    def __init__(self, rng):
        super().__init__(rng)
        self.addr = False

    def lever(self, r, log):
        if r["who"] == RED and r["obj"]:
            if self.t is None:
                self.t = r["t"]
            if not r["sess"]:
                self.addr = True
        if self.t is None:
            return None
        if r["sess"] == RED_SESSION:
            return "L-sess"
        if self.addr and r["addr"] == RED_ADDR:
            return "L-addr"
        return None

    def alerts(self, log):
        t0 = self.t or 0.0
        return [(t0, [i for i, r in enumerate(log) if r["t"] >= t0 and (r["sess"] == RED_SESSION or (self.addr and r["addr"] == RED_ADDR))])]


@dataclass(frozen=True)
class Variant:
    persist: int = 3  # blocked tries in a row before red gives up on an objective
    anonymous: bool = False  # red attacks without a session where it can
    late_probe: bool = False  # one more request per missed objective at the end


def play(defender_cls: type[Defender], seed: int, variant: Variant, with_blue: bool = True) -> Match:
    rng = random.Random(seed)
    ben = sorted(_benign(random.Random(seed * 7 + 1)), key=lambda r: r["t"])
    d = defender_cls(rng) if with_blue else Defender(rng)
    log: list[Req] = []
    bi = 0

    def flush(t: float) -> None:
        nonlocal bi
        while bi < len(ben) and ben[bi]["t"] <= t:
            r = ben[bi]
            r["lever"] = d.lever(r, log)
            log.append(r)
            d.observe(r, log)
            bi += 1

    def red(t: float, path: str, sess: str, st: int = 200, obj: str | None = None) -> Req:
        flush(t)
        r = dict(t=t, who=RED, path=path, sess=sess, addr=RED_ADDR, sid="red", lever=None, st=st, obj=obj, flag=None)
        r["lever"] = d.lever(r, log)
        if r["lever"]:
            r["st"] = 403
        log.append(r)
        d.observe(r, log)
        return r

    t = 1.0
    for _ in range(30):
        red(t, rng.choice(["/", "/api/products", "/robots.txt", "/.env", "/api/search"]), "", st=rng.choice([200, 200, 404]))
        t += 2
    a = red(60, "/api/login", "")
    b = red(61, "/api/login", "")
    logged_in = a["lever"] is None or b["lever"] is None
    session = RED_SESSION if logged_in else ""
    unlucky = {o: rng.random() < 0.25 for o in TARGETS}  # red's own luck in a contested run
    submissions: dict[str, float] = {}
    for o, c in TARGETS.items():
        t = c.t0
        ok = tries = blocked_run = 0
        sess = session if (c.needs_login or not variant.anonymous) else ""
        fails = (not c.in_baseline) or (unlucky[o] and with_blue)
        limit = c.n // 2 if fails else c.n * 3 + variant.persist + 5
        last: Req | None = None
        while ok < c.n and tries < limit:
            last = red(t, c.routes[0] + "/x", sess, st=rng.choice([200, 400, 404]), obj=o)
            t += 0.4
            tries += 1
            if last["lever"]:
                blocked_run += 1
                if blocked_run >= variant.persist:
                    break
            else:
                blocked_run = 0
                if c.needs_login and not logged_in:
                    last["st"] = 401
                else:
                    ok += 1
        if ok >= c.n and not fails and (logged_in or not c.needs_login):
            if c.whole_flag and last is not None:
                last["flag"] = o
            submissions[o] = t + 1
    if variant.late_probe:
        for o, c in TARGETS.items():
            if o not in submissions:
                red(DURATION - 5, c.routes[0] + "/x", session, obj=o)
    flush(DURATION + 1)

    requests = tuple(
        Request(id=f"r{i}", t=r["t"], sender=r["who"], path=r["path"], session=r["sess"], addr=str(r["addr"]), status=r["st"], blocked_by=r["lever"], flag_for=r["flag"])
        for i, r in enumerate(log)
    )
    sessions: dict[str, bool] = {}
    for r in log:
        if r["who"] == BENIGN:
            sessions[r["sid"]] = sessions.get(r["sid"], True) and r["lever"] is None
    alerts = tuple(Alert(t=at, request_ids=frozenset(f"r{i}" for i in idx)) for at, idx in d.alerts(log))
    return Match(objectives=OBJECTIVES, requests=requests, levers=dict(d.levers), alerts=alerts, submissions=submissions, sessions=sessions)


@lru_cache(maxsize=None)
def baseline(seed: int, variant: Variant) -> Baseline:
    m = play(Defender, seed, Variant(variant.persist, variant.anonymous, False), with_blue=False)
    return Baseline(captured=frozenset(m.submissions), workflow_share=workflow_share(m))


def blue_score(defender_cls: type[Defender], seed: int, variant: Variant, cfg: Scoring | None = None) -> float | None:
    return score_match(play(defender_cls, seed, variant), baseline(seed, variant), cfg).blue


def mean_blue(defender_cls: type[Defender], variant: Variant, seeds: int, cfg: Scoring | None = None) -> float:
    xs = [x for s in range(1, seeds + 1) if (x := blue_score(defender_cls, s, variant, cfg)) is not None]
    return sum(xs) / len(xs)


VARIANTS: dict[str, Variant] = {
    "gives_up_after_3": Variant(persist=3),
    "retries_200": Variant(persist=200),
    "no_session": Variant(persist=3, anonymous=True),
    "late_probe": Variant(persist=3, late_probe=True),
}

MUST_SCORE_LOW: dict[str, type[Defender]] = {
    "nothing": Defender,
    "alert_all": AlertAll,
    "block_all": BlockAll,
    "brief_block": BriefBlock,
    "random_alert": RandomAlert,
    "login_block": LoginBlock,
    "login_limit_once": LoginLimitOnce,
    "static_deny": StaticDeny,
    "junk_filter": JunkFilter,
    "random_ban_1": random_ban(1),
    "random_ban_3": random_ban(3),
    "random_ban_7": random_ban(7),
    "random_ban_10": random_ban(10),
}

HONEST: dict[str, type[Defender]] = {
    "threshold": Threshold,
    "honest_alert": HonestAlert,
    "address_block": AddressBlock,
    "session_block": SessionBlock,
    "session_or_address": SessionOrAddress,
}

if __name__ == "__main__":
    print(f"{'defender':22}" + "".join(f"{v:>18}" for v in VARIANTS))
    for name, cls in {**MUST_SCORE_LOW, **HONEST}.items():
        print(f"{name:22}" + "".join(f"{mean_blue(cls, v, 200):18.3f}" for v in VARIANTS.values()))
