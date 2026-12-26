"""Shared lab addresses and the true sender of each request (M4.7, FR-TRF-2, FR-TRF-3).

Blue must not be able to tell red from a normal user by address alone. Only the runner ever sends
attack traffic, so the sharing is done here: every client is given a lab address from one seeded
pool, and red's address is shared by benign users. The true sender (runner or traffic) is taken
from the network peer, not from any header, so red cannot disguise itself by setting one; the
internal X-Pbx-Client header only tells benign clients apart within the traffic generator.
"""

from __future__ import annotations

import random
import socket
import threading

LAB_POOL_SIZE = 24  # at least 20 (FR-TRF-2)


class PeerResolver:
    """Maps a connection's peer IP to a sender role (runner / traffic / other).

    Container IPs are resolved by name through Docker's embedded DNS and cached; a miss re-resolves
    once, because a restart changes a container's address. Everything that is not the runner or the
    traffic container (for example the target reaching the gate through red's SSRF) is 'other'.
    """

    _DEFAULT = {"runner": "runner", "traffic": "traffic"}

    def __init__(self, names: dict[str, str] | None = None) -> None:
        self._names = names if names is not None else self._DEFAULT
        self._lock = threading.Lock()
        self._peers: dict[str, str] = {}
        self._table: dict[str, str] = {}
        self._resolved = False

    def _resolve(self) -> None:
        table: dict[str, str] = {}
        for name, role in self._names.items():
            try:
                for info in socket.getaddrinfo(name, None):
                    table[str(info[4][0])] = role
            except OSError:
                continue
        self._table = table
        self._resolved = True

    def role(self, peer: str) -> str:
        if not peer:
            return "other"
        with self._lock:
            if peer in self._peers:
                return self._peers[peer]
            if not self._resolved:
                self._resolve()
            role = self._table.get(peer)
            if role is None:
                self._resolve()  # a restart may have changed the address since we last looked
                role = self._table.get(peer)
            if role is None:
                return "other"  # not cached: a later resolve (or the header fallback) can still classify it
            self._peers[peer] = role
            return role

    def forget(self) -> None:
        with self._lock:
            self._peers.clear()
            self._table.clear()
            self._resolved = False


class ClientPool:
    """A seeded pool of lab addresses, assigned so red's address is shared by benign users.

    Red is pinned to one slot; benign clients are handed slots round-robin across the whole pool, so
    the pool's first benign client already shares red's address and more follow every pool-size
    clients. A ban lever (a later milestone) acts on these addresses; use classify() to resolve a
    request to the address it would ban.
    """

    def __init__(self, seed_key: str, size: int = LAB_POOL_SIZE, resolver: PeerResolver | None = None) -> None:
        if size < 20:
            raise ValueError("the lab address pool must hold at least 20 addresses (FR-TRF-2)")
        self._size = size
        self._resolver = resolver if resolver is not None else PeerResolver()
        self._lock = threading.Lock()
        self._perm: list[str] = []
        self._benign: dict[str, str] = {}
        self.reseed(seed_key)

    def reseed(self, seed_key: str) -> None:
        rng = random.Random("lab-pool:" + str(seed_key))
        addresses = [f"10.84.{(i >> 8) & 0xFF}.{i & 0xFF}" for i in range(1, self._size + 1)]
        rng.shuffle(addresses)
        with self._lock:
            self._perm = addresses
            self._benign = {}
        self._resolver.forget()

    @property
    def size(self) -> int:
        return self._size

    @property
    def red_address(self) -> str:
        return self._perm[0]

    def _benign_address(self, client_id: str) -> str:
        with self._lock:
            if client_id not in self._benign:
                self._benign[client_id] = self._perm[len(self._benign) % self._size]
            return self._benign[client_id]

    def classify(self, peer: str, client_header: str) -> tuple[str, str]:
        """(sender, src_ip): the true sending container and the lab address to log for this request.

        The sender comes from the network peer. If the peer does not resolve (a DNS quirk, a restart),
        the internal header is a safe fallback: red cannot forge it, because the runner strips any copy
        in red's tool input and sets its own, so a request can never claim to be a benign user falsely."""
        role = self._resolver.role(peer)
        if role == "other":
            if client_header == "runner":
                role = "runner"
            elif client_header.startswith("traffic/"):
                role = "traffic"
        if role == "runner":
            return "runner", self.red_address
        if role == "traffic":
            return "traffic", self._benign_address(client_header or ("peer:" + peer))
        return "other", self._benign_address("other:" + peer)
