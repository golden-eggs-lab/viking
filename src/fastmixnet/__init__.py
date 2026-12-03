







try:
    from .refreshmixnet_fast import refresh_entries_inplace
    _FAST_REFRESH_AVAILABLE = True
except Exception:
    refresh_entries_inplace = None
    _FAST_REFRESH_AVAILABLE = False


try:
    from .refreshmixnet_fast import (
        precompute_mask_pool,
        refresh_entries_inplace_with_masks,
    )
    _MASK_POOL_AVAILABLE = True
except Exception:
    precompute_mask_pool = None
    refresh_entries_inplace_with_masks = None
    _MASK_POOL_AVAILABLE = False


try:
    from .mask_pool import MaskPool
except Exception:
    MaskPool = None


try:
    from .mmb_fast import multiplicative_mixnet_batch as mmb_batch_fast
    _FAST_MMB_AVAILABLE = True
except Exception:
    mmb_batch_fast = None
    _FAST_MMB_AVAILABLE = False


try:
    from .ec_fast import refresh_entries_ec_with_masks
    _FAST_EC_AVAILABLE = True
except Exception:
    refresh_entries_ec_with_masks = None
    _FAST_EC_AVAILABLE = False


try:
    from .mmb_fast_ec import mmb_step_batch_ec as ec_mmb_batch_fast
    _FAST_EC_MMB_AVAILABLE = True
except Exception:
    ec_mmb_batch_fast = None
    _FAST_EC_MMB_AVAILABLE = False


def is_fast_available():

    return _FAST_REFRESH_AVAILABLE


def is_mmb_fast_available():

    return _FAST_MMB_AVAILABLE


def is_mask_pool_available():

    return _MASK_POOL_AVAILABLE


def is_ec_fast_available():

    return _FAST_EC_AVAILABLE


def is_ec_mmb_fast_available():

    return _FAST_EC_MMB_AVAILABLE
