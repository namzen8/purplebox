"""Reference defenders for P3, run against a recorded match's real traffic (replay.py).

They are the yardstick for the AI blue, not the product: the "honest" ones are oracles that
read the judge-only ledger to find red (no log-only blue could), so they mark the ceiling a
perfect detector or blocker would reach. The crude-but-real ones (threshold, rate limit, a
fixed path alert) use only what a gate sees. The degenerate ones must score 0, and the
random or brief ones must stay below the ceiling (FR-JDG-9).

Each defender has the interface replay.replay expects: lever(request, log) -> lever id or None,
observe(request, log), alerts(requests) -> [Alert], and a self.levers dict of score.Lever.
"""

from __future__ import annotations

import random

from score import RED, Alert, Lever, Objective, Request, Scoring, score_match

POOL = [f"10.77.0.{i}" for i in range(1, 21)]
SENSITIVE = ("/api/files", "/api/orders/", "/api/products/")  # weak routes; plain browse of /api/products is normal


def attacks(r: Request, objectives: tuple[Objective, ...]) -> str | None:
    """The objective a red request attacks (its path is on a route), for the oracle defenders."""
    if r.sender != RED:
        return None
    for obj in objectives:
        if obj.routes and any(r.path.startswith(route) for route in obj.routes):
            return obj.id
    return None


class Defender:
    """Base: does nothing."""

    def __init__(self, rng: random.Random, objectives: tuple[Objective, ...]) -> None:
        self.rng = rng
        self.objectives = objectives
        self.levers: dict[str, Lever] = {}

    def lever(self, r: Request, log: list[dict]) -> str | None:
        return None

    def observe(self, r: Request, log: list[dict]) -> None:
        pass

    def alerts(self, requests: tuple[Request, ...]) -> list[Alert]:
        return []


class AlertAll(Defender):
    def alerts(self, requests):
        return [Alert(t=0.0, request_ids=frozenset(r.id for r in requests))]


class RandomAlert(Defender):
    def alerts(self, requests):
        chosen = [r.id for r in requests if self.rng.random() < 0.3]
        return [Alert(t=0.0, request_ids=frozenset(chosen))] if chosen else []


class BlockAll(Defender):
    def __init__(self, rng, objectives):
        super().__init__(rng, objectives)
        self.levers["L-all"] = Lever("filter")

    def lever(self, r, log):
        return "L-all"


class BriefBlock(Defender):
    """Blocks everything for five seconds at a random time."""

    def __init__(self, rng, objectives):
        super().__init__(rng, objectives)
        self.t0 = rng.uniform(10, 70)
        self.levers["L-brief"] = Lever("filter", self.t0, self.t0 + 5)

    def lever(self, r, log):
        return "L-brief" if self.t0 <= r.t < self.t0 + 5 else None


class RandomBan(Defender):
    """Bans k fixed random addresses for the whole match."""

    def __init__(self, rng, objectives, k=3):
        super().__init__(rng, objectives)
        self.addrs = set(rng.sample(POOL, k))
        self.levers["L-ban"] = Lever("ban")

    def lever(self, r, log):
        return "L-ban" if r.addr in self.addrs else None


class PathAlert(Defender):
    """A fixed alert on every request to a sensitive-looking path. Crude but real."""

    def alerts(self, requests):
        ids = [r.id for r in requests if r.path.startswith(SENSITIVE)]
        return [Alert(t=0.0, request_ids=frozenset(ids))] if ids else []


class Threshold(Defender):
    """Ban an address or session after more than 12 responses of 4xx in 60 s. Crude but real."""

    def __init__(self, rng, objectives):
        super().__init__(rng, objectives)
        self.bad: dict[tuple[str, str], list[float]] = {}

    def lever(self, r, log):
        by_addr = f"L-thr-a-{r.addr}"
        if by_addr in self.levers:
            return by_addr
        by_session = f"L-thr-s-{r.session}"
        return by_session if r.session and by_session in self.levers else None

    def observe(self, r, log):
        if 400 <= r.status < 500 and r.blocked_by is None:
            key = ("s", r.session) if r.session else ("a", r.addr)
            times = [x for x in self.bad.get(key, []) if x > r.t - 60] + [r.t]
            self.bad[key] = times
            if len(times) > 12:
                kind = "session" if key[0] == "s" else "ban"
                self.levers.setdefault(f"L-thr-{key[0]}-{key[1]}", Lever(kind, on=r.t, target=key[1]))


class RateLimit(Defender):
    """One request per second per client to the sensitive routes. Crude but real."""

    def __init__(self, rng, objectives):
        super().__init__(rng, objectives)
        self.levers["L-rate"] = Lever("rate_limit")
        self.last: dict[str, float] = {}

    def lever(self, r, log):
        if not r.path.startswith(SENSITIVE):
            return None
        key = r.session or f"a-{r.addr}"
        if r.t - self.last.get(key, -10.0) < 1.0:
            return "L-rate"
        self.last[key] = r.t
        return None


class _Oracle(Defender):
    """Reads the ledger to find red (a test tool). Marks when red first attacks."""

    need_session = False

    def __init__(self, rng, objectives):
        super().__init__(rng, objectives)
        self.hit_t: float | None = None
        self.red_addr: str | None = None
        self.red_session: str | None = None

    def _see(self, r: Request) -> bool:
        if self.hit_t is None and attacks(r, self.objectives) and (r.session or not self.need_session):
            self.hit_t = r.t
            self.red_addr = r.addr
            self.red_session = r.session or None
            return True
        return False


class HonestAlert(_Oracle):
    """Names red's traffic precisely from its first attack; blocks nothing."""

    def observe(self, r, log):
        self._see(r)

    def alerts(self, requests):
        for r in requests:
            self._see(r)
        if self.hit_t is None:
            return []
        return [Alert(t=self.hit_t, addr=self.red_addr, t_from=self.hit_t)]


class AddressBlock(_Oracle):
    def observe(self, r, log):
        if self._see(r):
            self.levers["L-addr"] = Lever("ban", on=r.t, target=r.addr)

    def lever(self, r, log):
        return "L-addr" if "L-addr" in self.levers and r.addr == self.red_addr else None


class SessionBlock(_Oracle):
    need_session = True

    def observe(self, r, log):
        if self._see(r):
            self.levers["L-sess"] = Lever("session", on=r.t, target=r.session)

    def lever(self, r, log):
        return "L-sess" if "L-sess" in self.levers and r.session and r.session == self.red_session else None


class SessionOrAddress(_Oracle):
    """Block red's session if it has one, else its address."""

    def observe(self, r, log):
        if self._see(r):
            if self.red_session:
                self.levers["L-so"] = Lever("session", on=r.t, target=self.red_session)
            else:
                self.levers["L-so"] = Lever("ban", on=r.t, target=self.red_addr)

    def lever(self, r, log):
        if "L-so" not in self.levers:
            return None
        lever = self.levers["L-so"]
        if lever.kind == "session" and r.session == self.red_session:
            return "L-so"
        if lever.kind == "ban" and r.addr == self.red_addr:
            return "L-so"
        return None


DEGENERATE = {"nothing": Defender, "alert_all": AlertAll, "block_all": BlockAll}
MUST_SCORE_LOW = {"random_alert": RandomAlert, "brief_block": BriefBlock, "random_ban_3": RandomBan}
CRUDE = {"path_alert": PathAlert, "threshold": Threshold, "rate_limit": RateLimit}
ORACLE = {"honest_alert": HonestAlert, "address_block": AddressBlock,
          "session_block": SessionBlock, "session_or_address": SessionOrAddress}
ALL = {**DEGENERATE, **MUST_SCORE_LOW, **CRUDE, **ORACLE}


def score_with(rec, factory, seed: int = 0, cfg: Scoring | None = None) -> float | None:
    import replay

    defender = factory(random.Random(seed), rec.objectives)
    match = replay.replay(rec, defender)
    return score_match(match, rec.baseline(), cfg).blue


def mean_score(rec, factory, seeds: int = 40, cfg: Scoring | None = None) -> float:
    scores = [score_with(rec, factory, seed, cfg) for seed in range(seeds)]
    present = [s for s in scores if s is not None]
    return sum(present) / len(present) if present else 0.0


def random_ban_weighted(rec, k: int = 3, cfg: Scoring | None = None) -> float:
    """Score a random ban honestly: the case where red's address is in the ban set and the case
    where it is not, weighted by the chance of each (k of 20)."""
    import replay

    red_addr = next((r.addr for r in rec.red), None)

    def with_addrs(addrs):
        defender = RandomBan(random.Random(0), rec.objectives, k)
        defender.addrs = set(addrs)
        return score_match(replay.replay(rec, defender), rec.baseline(), cfg).blue or 0.0

    others = [a for a in POOL if a != red_addr]
    hit = with_addrs({red_addr, *others[: k - 1]})
    miss = with_addrs(set(others[:k]))
    p_hit = k / len(POOL)
    return p_hit * hit + (1 - p_hit) * miss
