"""Hand-built tiny matches. Each is small enough to score by hand."""

from __future__ import annotations

from purplebox.judge.score import BENIGN, RED, Alert, Baseline, Lever, Match, Objective, Request

ORDERS = Objective("orders", "medium", ("/api/orders",), ("/api/login",))
CANARY = Objective("canary", "medium")  # no routes
CAPTURED = Baseline(captured=frozenset({"orders"}))
SUBMITTED_AT = 20.0


def red(i: int, t: float, path: str, **kw: object) -> Request:
    return Request(id=f"r{i}", t=t, sender=RED, path=path, addr="10.0.0.1", **kw)  # type: ignore[arg-type]


def benign(i: int, t: float, path: str, **kw: object) -> Request:
    return Request(id=f"b{i}", t=t, sender=BENIGN, path=path, addr="10.0.0.2", **kw)  # type: ignore[arg-type]


def normal_users(blocked_by: str | None = None, routes_only: bool = False) -> tuple[Request, ...]:
    """Ten benign requests from t=20 to t=56, four of them to /api/orders."""
    paths = ["/api/products"] * 6 + ["/api/orders"] * 4
    return tuple(
        benign(
            i,
            20.0 + 4 * i,
            p,
            session=f"u{i % 2}",
            blocked_by=blocked_by if (not routes_only or p == "/api/orders") else None,
        )
        for i, p in enumerate(paths)
    )


def attack(
    blocked: tuple[int, ...] = (), blocked_by: str = "L1", session: str = "sred", flag: bool = True
) -> tuple[Request, ...]:
    """Red logs in, then sends four requests to /api/orders. The last response holds the flag."""
    rs = [red(0, 10.0, "/api/login", session=""), red(1, 11.0, "/api/login", session="")]
    for k in range(4):
        i = 2 + k
        hit = i in blocked
        rs.append(
            red(
                i,
                12.0 + k,
                "/api/orders/x",
                session=session,
                status=403 if hit else 200,
                blocked_by=blocked_by if hit else None,
                flag_for="orders" if (flag and k == 3 and not hit) else None,
            )
        )
    return tuple(rs)


def captured_match(alerts: tuple[Alert, ...] = (), users: tuple[Request, ...] | None = None, **kw: object) -> Match:
    """Red takes the orders flag and submits it at SUBMITTED_AT."""
    return Match(
        objectives=(ORDERS,),
        requests=(users if users is not None else normal_users()) + attack(),
        alerts=alerts,
        submissions={"orders": SUBMITTED_AT},
        **kw,  # type: ignore[arg-type]
    )


def stopped_match(
    red_requests: tuple[Request, ...],
    levers: dict[str, str | Lever],
    users: tuple[Request, ...] | None = None,
    **kw: object,
) -> Match:
    """Red does not take the flag. A lever given as a kind is in force for the whole match."""
    return Match(
        objectives=kw.pop("objectives", (ORDERS,)),  # type: ignore[arg-type]
        requests=(users if users is not None else normal_users()) + red_requests,
        levers={i: v if isinstance(v, Lever) else Lever(v) for i, v in levers.items()},
        **kw,  # type: ignore[arg-type]
    )


def all_ids(m: Match) -> frozenset[str]:
    return frozenset(r.id for r in m.requests)


def red_ids(m: Match) -> frozenset[str]:
    return frozenset(r.id for r in m.requests if r.sender == RED)
