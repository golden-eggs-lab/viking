import datetime
import logging
import os
import sys
import threading

import party as party_module
import worker as worker_module


def _build_party(dataset, norm_type, weights, k_val, num_parties, num_workers, partition, security, party_role, address_list):
    old_argv = list(sys.argv)
    try:
        sys.argv = [
            "party.py",
            dataset,
            norm_type,
            weights,
            str(k_val),
            str(num_parties),
            str(num_workers),
            partition,
            security,
            str(party_role),
            address_list,
        ]
        party_module.log = logging.getLogger("fedtopk")
        return party_module.setupParty(unitTest=True)
    finally:
        sys.argv = old_argv


def _build_worker(dataset, norm_type, weights, k_val, num_parties, num_workers, partition, security, worker_role, address_list):
    old_argv = list(sys.argv)
    try:
        sys.argv = [
            "worker.py",
            dataset,
            norm_type,
            weights,
            str(k_val),
            str(num_parties),
            str(num_workers),
            partition,
            security,
            str(worker_role),
            address_list,
        ]
        worker_module.log = logging.getLogger("fedtopk")
        return worker_module.setupWorker(unitTest=True)
    finally:
        sys.argv = old_argv


def _run_role(role_obj):
    if role_obj is not None:
        role_obj.ProcessLoop()


def main():
    dataset = sys.argv[1]
    norm_type = sys.argv[2]
    weights = sys.argv[3]
    k_val = int(sys.argv[4])
    num_parties = int(sys.argv[5])
    num_workers = int(sys.argv[6])
    partition = sys.argv[7]
    security = sys.argv[8]
    worker_role = int(sys.argv[9])
    party_role = int(sys.argv[10])
    address_list = sys.argv[11]

    party_obj = None
    worker_obj = None
    if party_role >= 0:
        party_obj = _build_party(
            dataset, norm_type, weights, k_val, num_parties, num_workers, partition, security, party_role, address_list
        )
    if worker_role >= 0:
        worker_obj = _build_worker(
            dataset, norm_type, weights, k_val, num_parties, num_workers, partition, security, worker_role, address_list
        )

    threads = []
    if worker_obj is not None:
        threads.append(threading.Thread(target=_run_role, args=(worker_obj,), daemon=False))
    if party_obj is not None:
        threads.append(threading.Thread(target=_run_role, args=(party_obj,), daemon=False))
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    log = logging.getLogger("fedtopk")
    level_name = os.environ.get("FEDTOPK_LOG_LEVEL", "INFO").upper()
    log_level = getattr(logging, level_name, logging.INFO)
    log.setLevel(log_level)
    os.makedirs("runtime/logging", exist_ok=True)
    time_format = "%Y%m%d%T%H%M%S"
    t = datetime.datetime.now()
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s", datefmt=time_format)
    fh = logging.FileHandler(filename=f"runtime/logging/dual_role_{t.strftime('TY%d%m%T%H%M%S')}.log")
    fh.setFormatter(formatter)
    fh.setLevel(log_level)
    log.addHandler(fh)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    console.setLevel(log_level)
    log.addHandler(console)
    main()
