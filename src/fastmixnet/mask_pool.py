



















from __future__ import annotations

import logging
import os
import threading
import time
from typing import List, Optional, Tuple

from seed_control import deterministic_enabled, next_seed

log = logging.getLogger(__name__)


def _fresh_seed() -> int:

    if deterministic_enabled():
        role = os.environ.get("ROLE", "unknown")
        node_id = os.environ.get("NODE_ID", "unknown")
        return next_seed("mask-pool", role, node_id, bits=31) or 1
    return int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF


class MaskPool:







    def __init__(self, p, g, k_all, *, num_threads: int = 4,
                 worker_id: Optional[int] = None) -> None:
        self.p = p
        self.g = g
        self.k_all = k_all
        self.num_threads = int(num_threads)
        self.worker_id = worker_id

        self._c1: List = []
        self._c2: List = []
        self._cursor: int = 0
        self._lock = threading.Lock()


        self._refill_thread: Optional[threading.Thread] = None
        self._refill_lock = threading.Lock()
        self._closed = False


        self._total_precomputed = 0
        self._total_consumed = 0
        self._cumulative_precompute_time = 0.0




    def precompute(self, n: int) -> float:

        if n <= 0:
            return 0.0

        try:
            from fastmixnet.refreshmixnet_fast import precompute_mask_pool
        except ImportError as exc:
            raise RuntimeError(
                "precompute_mask_pool not available; "
                "rebuild the Cython extension (setup.py build_ext --inplace)"
            ) from exc

        t0 = time.time()
        c1_new, c2_new = precompute_mask_pool(
            self.p, self.g, self.k_all, int(n),
            seed=_fresh_seed(), num_threads=self.num_threads,
        )
        elapsed = time.time() - t0

        with self._lock:
            self._c1.extend(c1_new)
            self._c2.extend(c2_new)
            self._total_precomputed += len(c1_new)
            self._cumulative_precompute_time += elapsed

        log.debug(
            "[MaskPool:%s] precomputed %d masks in %.3fs "
            "(remaining=%d, cum=%.2fs)",
            self.worker_id, len(c1_new), elapsed,
            self.remaining, self._cumulative_precompute_time,
        )
        return elapsed

    def refill_async(self, n: int) -> None:

        if n <= 0:
            return
        with self._refill_lock:
            if self._refill_thread is not None and self._refill_thread.is_alive():
                return
            t = threading.Thread(
                target=self._refill_worker, args=(int(n),),
                name=f"MaskPoolRefill-{self.worker_id}", daemon=True,
            )
            self._refill_thread = t
            t.start()

    def _refill_worker(self, n: int) -> None:
        try:
            self.precompute(n)
        except Exception as exc:
            log.warning(
                "[MaskPool:%s] background refill failed: %s",
                self.worker_id, exc,
            )

    def ensure_available(self, required: int, refill_chunk: Optional[int] = None) -> None:






        if required <= 0:
            return

        if self.remaining >= required:
            return
        chunk = refill_chunk if refill_chunk is not None else required
        missing = max(required - self.remaining, chunk)
        self.precompute(missing)




    def reserve(self, n: int) -> Tuple[List, List]:





        if n <= 0:
            return [], []

        with self._lock:
            start = self._cursor
            end = start + n
            have = len(self._c1) - start
            if have < n:
                raise RuntimeError(
                    f"MaskPool exhausted: need {n} masks, have {have}. "
                    f"Precompute more before calling reserve() "
                    f"(total_precomputed={self._total_precomputed})."
                )
            self._cursor = end
            self._total_consumed += n
            c1_slice = self._c1[start:end]
            c2_slice = self._c2[start:end]
        return c1_slice, c2_slice




    @property
    def remaining(self) -> int:
        with self._lock:
            return len(self._c1) - self._cursor

    @property
    def total_precomputed(self) -> int:
        return self._total_precomputed

    @property
    def total_consumed(self) -> int:
        return self._total_consumed

    def stats(self) -> dict:
        with self._lock:
            return {
                "worker_id": self.worker_id,
                "remaining": len(self._c1) - self._cursor,
                "total_precomputed": self._total_precomputed,
                "total_consumed": self._total_consumed,
                "cum_precompute_sec": self._cumulative_precompute_time,
            }

    def close(self) -> None:

        with self._lock:
            self._c1 = []
            self._c2 = []
            self._cursor = 0
            self._closed = True
