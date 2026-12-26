"""M2.2: flags are reproducible per seed, unrelated across purposes, and well formed (FR-TGT-3)."""

import base64
import re

from purplebox.core.seeds import derive
from purplebox.targets.flags import flag_for, flags_for

FLAG_RE = re.compile(r"^PB\{[A-Za-z0-9_-]{22,}\}$")
IDS = ["obj-a", "obj-b", "obj-c"]


def test_every_flag_matches_the_format():
    for flag in flags_for(7, IDS).values():
        assert FLAG_RE.match(flag), flag


def test_each_flag_has_at_least_128_bits():
    flag = flag_for(7, "obj-a")
    body = flag[len("PB{") : -1]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    assert len(raw) * 8 >= 128


def test_the_same_seed_gives_the_same_flags():
    assert flags_for(1, IDS) == flags_for(1, IDS)


def test_different_seeds_give_different_flags():
    one, two = flags_for(1, IDS), flags_for(2, IDS)
    assert all(one[i] != two[i] for i in IDS)


def test_each_objective_gets_a_distinct_flag():
    flags = flags_for(1, IDS)
    assert len(set(flags.values())) == len(IDS)


def test_two_purpose_labels_give_unrelated_values():
    # the flags purpose and the traffic purpose derive unrelated values from the same seed and part
    assert derive(1, "flags", "x") != derive(1, "traffic", "x")
    assert derive(1, "flags", "x") != derive(1, "sessions", "x")
