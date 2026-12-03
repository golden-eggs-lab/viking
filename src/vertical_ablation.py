

import os

MODES = ("Prune", "NoPrune", "FullScan", "VariantI2", "VariantI3")
I2_PROTOCOL = "encrypted-all-to-all-v2"


def configured_full_scan_selection():
    method = os.environ.get("FEDTOPK_FULL_SCAN_SELECTION", "full-sort")
    if method not in ("full-sort", "heap-topk"):
        raise ValueError("FullScan selection must be full-sort or heap-topk")
    return method


def configured_mode(partition):
    mode = os.environ.get("FEDTOPK_VERTICAL_MODE", "Prune")
    if mode not in MODES:
        raise ValueError(f"FEDTOPK_VERTICAL_MODE must be one of {MODES}")
    if mode != "Prune" and partition != "vertical":
        raise ValueError(f"{mode} is only supported for vertical partitioning")
    return mode


def configure_query(comm, metadata):
    mode = metadata.get("vertical_mode", "Prune")
    if mode not in MODES:
        raise ValueError("Invalid vertical query mode")
    if mode != getattr(comm, "verticalMode", "Prune"):
        raise ValueError("Party/worker vertical modes disagree")
    if mode in ("NoPrune", "FullScan", "VariantI2", "VariantI3"):
        rows = metadata.get("dataset_rows")
        if type(rows) is not int or rows < 1 or not 1 <= comm.k <= rows:
            raise ValueError(f"{mode} requires public dataset_rows >= k >= 1")
        if getattr(comm, "data", None) is not None and len(comm.data) != rows:
            raise ValueError("Vertical parties have different dataset row counts")
        comm.datasetRows = rows
        if mode == "VariantI2" and metadata.get("i2_protocol") != I2_PROTOCOL:
            raise ValueError("I2 requires the encrypted all-to-all protocol; plaintext I2 is obsolete")
        if mode in ("VariantI2", "VariantI3"):
            if (comm.security_level != "secure" or comm.transport_kind != "grpc"
                    or comm.numberWorkers < 2 or comm.numberParties < 2
                    or getattr(comm, "_coord_mode", "fixed") != "fixed"
                    or comm.get_round_leader() != comm.numberParties):
                raise ValueError("I2/I3 require the secure vertical gRPC setup with a fixed first-worker coordinator, m>=2, w>=2")
        if mode == "FullScan":
            if metadata.get("full_scan_selection", "full-sort") != configured_full_scan_selection():
                raise ValueError("Party/worker FullScan selection methods disagree")
        if mode == "NoPrune":
            comm.noPruneRounds = rows


def finish_no_prune_round(comm):

    budget = getattr(comm, "noPruneRounds", None)
    if budget is None:
        raise RuntimeError("NoPrune query metadata was not initialized")
    comm.thresholdCheck = int(comm.numRounds) + 1 >= budget
    comm.checkTA = False
