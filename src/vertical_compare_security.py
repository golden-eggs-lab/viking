import math
import os


DEFAULT_MASK_ENTROPY_BITS = 128
DEFAULT_SAFETY_MARGIN_BITS = 16


def _env_int(name, default):
    value = os.environ.get(name)
    if value is None or value == "" or value == "auto":
        return default
    return int(value)


def score_diff_bits():
    return max(1, _env_int("FEDTOPK_COMP_BITLEN", 64) + 1)


def aggregate_mask_entropy_bits():
    return max(0, _env_int("FEDTOPK_SCORE_MASK_ENTROPY_BITS", DEFAULT_MASK_ENTROPY_BITS))


def safety_margin_bits():
    return max(0, _env_int("FEDTOPK_SCORE_MASK_SAFETY_BITS", DEFAULT_SAFETY_MARGIN_BITS))


def required_paillier_bits():
    override = os.environ.get("FEDTOPK_VERTICAL_PAILLIER_BITS")
    if override:
        return max(16, int(override))
    return max(
        16,
        score_diff_bits() + aggregate_mask_entropy_bits() + safety_margin_bits() + 2,
    )


def per_worker_mask_bits(number_workers):
    workers = max(1, int(number_workers))
    entropy = aggregate_mask_entropy_bits()
    if entropy <= 0:
        return 1
    return max(1, math.ceil(entropy / workers))


def derive_paillier_bits_for_outer(eg_bits, number_workers):
    workers = max(1, int(number_workers))
    if os.environ.get("FEDTOPK_ENABLE_SCORE_SCALAR_MASK", "0") != "1":
        return max(16, score_diff_bits() + safety_margin_bits() + 2), 0
    requested_per = per_worker_mask_bits(workers)
    score_bits = score_diff_bits()
    margin = safety_margin_bits()
    outer_bits = max(1, int(eg_bits))
    for mask_bits in range(requested_per, 0, -1):
        p_bits = max(16, score_bits + (mask_bits * workers) + margin + 2)
        max_product = 1 << (mask_bits * workers)



        if (2 * p_bits * max_product) < (outer_bits - 2):
            return p_bits, mask_bits
    return max(16, score_bits + margin + 2), 0


def effective_per_worker_mask_bits(pkey, eg_p, number_workers):
    if os.environ.get("FEDTOPK_ENABLE_SCORE_SCALAR_MASK", "0") != "1":
        return 0
    workers = max(1, int(number_workers))
    requested = per_worker_mask_bits(workers)
    n_bits = max(1, int(pkey.u).bit_length())
    n2_bits = max(1, int(pkey.usquare).bit_length())
    eg_bits = max(1, int(eg_p).bit_length())
    for mask_bits in range(requested, 0, -1):
        domain_required_bits = score_diff_bits() + (mask_bits * workers)
        if domain_required_bits >= n_bits:
            continue



        max_exponent_product = 1 << (mask_bits * workers)
        if n2_bits * max_exponent_product >= (eg_bits - 2):
            continue
        return mask_bits
    return 0


def max_score_diff():
    return (1 << score_diff_bits()) - 1


def max_mask_product(number_workers, mask_bits=None):
    workers = max(1, int(number_workers))
    if mask_bits is None:
        mask_bits = per_worker_mask_bits(workers)
    if mask_bits <= 0:
        return 1
    return (1 << int(mask_bits)) ** workers


def assert_domain_capacity(pkey, number_workers, mask_bits=None):
    max_abs = max_score_diff()
    max_product = max_mask_product(number_workers, mask_bits)
    required = max_abs * max_product
    limit = int(pkey.u) // 2
    if required >= limit:
        raise RuntimeError(
            "[SCORE_MASK_CONFIG] Paillier signed domain is too small for vertical "
            f"comparison masking: n_bits={int(pkey.u).bit_length()} "
            f"score_diff_bits={score_diff_bits()} "
            f"aggregate_mask_entropy_bits={aggregate_mask_entropy_bits()} "
            f"per_worker_mask_bits={mask_bits if mask_bits is not None else per_worker_mask_bits(number_workers)} "
            f"workers={int(number_workers)}. Increase FEDTOPK_VERTICAL_PAILLIER_BITS "
            "or lower FEDTOPK_SCORE_MASK_ENTROPY_BITS."
        )
    return required, limit


def assert_outer_embedding_capacity(pkey, eg_p, num_parties, num_workers):
    components = int(num_parties) + (2 * int(num_workers))
    required = max(1, components) * int(pkey.usquare)
    if required >= int(eg_p):
        raise RuntimeError(
            "[SCORE_MASK_CONFIG] Paillier ciphertext does not fit in the configured "
            f"ElGamal/PIR payload: paillier_cipher_bits={int(pkey.usquare).bit_length()} "
            f"eg_bits={int(eg_p).bit_length()} components={components}. "
            "Increase FEDTOPK_EG_BIT_LEN or lower FEDTOPK_VERTICAL_PAILLIER_BITS."
        )
    return required, int(eg_p)


def derive_budget(pkey, eg_p=None, num_parties=None, num_workers=1):
    effective_mask_bits = None
    if eg_p is not None:
        effective_mask_bits = effective_per_worker_mask_bits(pkey, eg_p, num_workers)
    domain_required, domain_limit = assert_domain_capacity(pkey, num_workers, effective_mask_bits)
    embed_required = embed_limit = None
    if eg_p is not None and num_parties is not None:
        embed_required, embed_limit = assert_outer_embedding_capacity(
            pkey, eg_p, num_parties, num_workers
        )
    return {
        "paillier_n_bits": int(pkey.u).bit_length(),
        "paillier_cipher_bits": int(pkey.usquare).bit_length(),
        "score_diff_bits": score_diff_bits(),
        "aggregate_mask_entropy_bits": aggregate_mask_entropy_bits(),
        "effective_aggregate_mask_bits": (effective_mask_bits or 0) * max(1, int(num_workers)),
        "per_worker_mask_bits": per_worker_mask_bits(num_workers),
        "effective_per_worker_mask_bits": effective_mask_bits,
        "mask_product_upper_bits": max(1, max_mask_product(num_workers, effective_mask_bits)).bit_length(),
        "domain_required_bits": max(1, domain_required).bit_length(),
        "domain_limit_bits": max(1, domain_limit).bit_length(),
        "embed_required_bits": None if embed_required is None else max(1, embed_required).bit_length(),
        "embed_limit_bits": None if embed_limit is None else max(1, embed_limit).bit_length(),
    }


def assert_protocol_invariants(num_parties, num_workers):
    parties = int(num_parties)
    workers = int(num_workers)
    if parties <= 0 or workers <= 0:
        raise RuntimeError("[PROTOCOL_INVARIANT] num_parties and num_workers must be positive")

    coord_mode = str(os.environ.get("FEDTOPK_COORD_MODE", "fixed")).strip().lower()
    if coord_mode not in ("fixed", "rotating"):
        raise RuntimeError(
            f"[PROTOCOL_INVARIANT] Unsupported FEDTOPK_COORD_MODE={coord_mode}. "
            "Use fixed or rotating."
        )

    dual_role = os.environ.get("FEDTOPK_DUAL_ROLE", "0") == "1"
    if workers > parties:
        raise RuntimeError(
            "[PROTOCOL_INVARIANT] num_workers must be <= num_parties for vertical mixnet."
        )
    if dual_role and workers > parties:
        raise RuntimeError(
            "[PROTOCOL_INVARIANT] FEDTOPK_DUAL_ROLE=1 requires num_workers <= num_parties."
        )

    return {
        "num_parties": parties,
        "num_workers": workers,
        "coord_mode": coord_mode,
        "dual_role": dual_role,
    }
