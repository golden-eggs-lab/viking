






from __future__ import annotations

import hashlib
import os
import random
import threading
from typing import Any, Optional

import gmpy2

try:
    import numpy as np
except Exception:
    np = None

_counter_lock = threading.Lock()
_counters = {}


def base_seed() -> Optional[str]:
    seed = os.environ.get("FEDTOPK_SEED", "")
    return str(seed) if seed != "" else None


def deterministic_enabled() -> bool:
    return base_seed() is not None


def derive_seed(*parts: Any, bits: int = 31) -> int:
    seed = base_seed()
    if seed is None:
        return random.SystemRandom().getrandbits(bits)
    h = hashlib.sha256()
    h.update(seed.encode("utf-8"))
    for part in parts:
        h.update(b"\0")
        h.update(str(part).encode("utf-8"))
    value = int.from_bytes(h.digest(), "big")
    if bits <= 0:
        return value
    return value & ((1 << bits) - 1)


def next_seed(*parts: Any, bits: int = 31) -> int:
    key = tuple(str(p) for p in parts)
    with _counter_lock:
        idx = _counters.get(key, 0)
        _counters[key] = idx + 1
    return derive_seed(*parts, idx, bits=bits)


def gmp_random_state(*parts: Any):
    seed = derive_seed("gmp", *parts, bits=31)
    if seed <= 0:
        seed = 1
    return gmpy2.random_state(seed)


def seed_process(role: str, role_number: int) -> None:
    if not deterministic_enabled():
        return
    py_seed = derive_seed("python", role, role_number, bits=64)
    random.seed(py_seed)
    if np is not None:
        np.random.seed(derive_seed("numpy", role, role_number, bits=32))


def deterministic_randbelow(upper: int, *parts: Any) -> int:
    if upper <= 0:
        raise ValueError("upper must be positive")
    if not deterministic_enabled():
        import secrets
        return secrets.randbelow(upper)
    bits = max(int(upper - 1).bit_length(), 1)
    while True:
        value = next_seed("randbelow", *parts, bits=bits)
        if value < upper:
            return value
