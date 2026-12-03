














import os

_master = os.environ.get("FEDTOPK_DEBUG", "0") == "1"

DEBUG_COMPARATOR   = _master or os.environ.get("FEDTOPK_DEBUG_COMPARATOR", "0") == "1"
DEBUG_SORT_ORACLE  = _master or os.environ.get("FEDTOPK_DEBUG_SORT_ORACLE", "0") == "1"
ASSERT_EXPECTED    = _master or os.environ.get("FEDTOPK_ASSERT_EXPECTED", "0") == "1"
