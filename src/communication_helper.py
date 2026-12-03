import heapq
import time
import os
from typing import Optional
from threading import BrokenBarrierError, Lock
from multiprocessing.connection import Listener, Client, wait
import numpy as np
import pickle
import logging


from concurrent.futures import ThreadPoolExecutor
from debug_flags import DEBUG_COMPARATOR
from messages import EntryStorage
from vertical_ablation import configure_query, finish_no_prune_round
from mmb_codec import (
    encode_mmb_batch, decode_mmb_batch, is_mmb_binary,
    encode_ec_mmb_batch, encode_entry_batch, encode_ec_entry_batch,
    decode_entry_batch, is_entry_batch_binary,
)
from security.ec_elgamal import ECElGamal, ECPoint
import threading
import queue
from collections import deque

picklingFlag = False
log = logging.getLogger('fedtopk')

class CommunicationEnvironment():
    def __init__(self, addresses, numberParties, numberWorkers, roles, lock=None, transport_kind: str = "manager"):
        self.addresses          = addresses
        self.numberParties      = numberParties
        self.numberWorkers      = numberWorkers
        self.numberParticipants = self.numberParties + self.numberWorkers
        self.roles              = roles
        self.messageKeys        = ['QW', 'KV', 'KM', 'EK', 'PK', 'GP', 'GK', 'MM', 'MMB', 'VM', 'RE', 'DR', 'IC', 'XX', 'QR', 'RG', 'RS', 'RF', 'BW', 'CM', 'CQ', 'ST', 'LS']


        self.message_thread_pool = ThreadPoolExecutor(max_workers=8)

        self.message_locks = {
            'msg_store': Lock(),
            'aggregateTopK': Lock(),
            'ElGamalPubKeys': Lock(),
            'PaillierPubKeys': Lock(),
            'ID_store': Lock(),
            'ID_set': Lock(),
            'pir_queries': Lock(),
            'topKreturn': Lock(),
            'checkTA': Lock(),
            'RcvStatus': Lock(),
        }


        self.pending_heap_inserts = 0

        self.sx_pending = deque()


        import multiprocessing
        default_send_workers = min(64, max(8, 2 * multiprocessing.cpu_count()))
        max_send_workers = int(os.environ.get("FEDTOPK_SEND_THREADS", str(default_send_workers)))
        self.send_thread_pool = ThreadPoolExecutor(max_workers=max_send_workers, thread_name_prefix="SendWorker")
        log.debug(f'[PERF] send_thread_pool initialized with {max_send_workers} workers')
        self.send_callbacks = {}
        self.send_acks = {}
        self.send_locks = {
            'callbacks': Lock(),
            'acks': Lock(),
        }


        self.critical_message_types = {'QW', 'EK', 'PK', 'GP', 'TA', 'SG', 'QR'}




        self.transport_kind = str(transport_kind or "manager").lower()
        self._lock = lock


        self._inbox = None
        self._grpc_transport = None



        self._grpc_ready_peers = set()





        self.comm_metrics = {"sent": {}, "recv": {}}
        self._comm_metrics_lock = Lock()
        self._protocol_round = 0
        self._coord_mode = str(os.environ.get("FEDTOPK_COORD_MODE", "fixed")).strip().lower()
        self._coord_start = int(os.environ.get("FEDTOPK_COORD_START", "0") or 0)
        self._fixed_coordinator = os.environ.get("FEDTOPK_COORD_FIXED_ROLE")
        if os.environ.get("FEDTOPK_DUAL_ROLE", "0") == "1" and self._coord_mode == "rotating":




            self._coord_mode = "fixed"

    def set_protocol_round(self, round_id: int) -> None:
        try:
            self._protocol_round = max(0, int(round_id))
        except Exception:
            self._protocol_round = 0

    def get_protocol_round(self) -> int:
        return int(getattr(self, "_protocol_round", 0))

    def get_worker_roles(self):
        workers = list(range(self.numberParties, self.numberParticipants))



        if getattr(self, "_coord_mode", "fixed") == "rotating" and len(workers) > 1:
            return workers[:-1]
        return workers

    def get_round_leader(self, round_id: Optional[int] = None) -> int:
        workers = self.get_worker_roles()
        if not workers:
            raise RuntimeError("No worker roles available for coordinator selection")
        if self._fixed_coordinator is not None and self._fixed_coordinator != "":
            return int(self._fixed_coordinator)
        mode = getattr(self, "_coord_mode", "fixed")
        if mode == "rotating":
            rid = self.get_protocol_round() if round_id is None else int(round_id)
            idx = (int(self._coord_start) + max(0, rid)) % len(workers)
            return workers[idx]
        return workers[0]

    def is_round_leader(self, role_number: Optional[int] = None, round_id: Optional[int] = None) -> bool:
        rn = self.roleNumber if role_number is None else int(role_number)
        return int(rn) == int(self.get_round_leader(round_id=round_id))

    def _metrics_add_sent(self, msg_code: str, msg_bytes: int) -> None:
        try:
            with self._comm_metrics_lock:
                d = self.comm_metrics["sent"].setdefault(str(msg_code), {"count": 0, "bytes": 0})
                d["count"] += 1
                d["bytes"] += int(msg_bytes)
        except Exception:

            pass

    def _metrics_add_recv(self, msg_code: str, msg_bytes: int, latency_s: float) -> None:
        try:
            with self._comm_metrics_lock:
                d = self.comm_metrics["recv"].setdefault(
                    str(msg_code), {"count": 0, "bytes": 0, "latency_s_total": 0.0}
                )
                d["count"] += 1
                d["bytes"] += int(msg_bytes)
                d["latency_s_total"] += float(latency_s)
        except Exception:
            pass

    def SetupSocket(self):
        if self.transport_kind == "grpc":

            from transport.inbox import Inbox
            from transport.grpc_transport import GrpcTransport

            if self._inbox is None:
                self._inbox = Inbox()
            if self._grpc_transport is None:
                self._grpc_transport = GrpcTransport(self.addresses, self.roleNumber, self._inbox)

            self._grpc_transport.start_server()

            self.socket = None
        else:


            self.socket = Listener(('0.0.0.0', self.addresses[self.roleNumber][1]))


        if self.transport_kind == "manager":
            try:


                b = self.manager.wait0().wait()

                elapsed_time = round(time.time() - self.startTime, 5)
                log.debug(f'Elapsed time CONNECT: {elapsed_time}')

            except Exception as e:
                log.debug('Setup socket barrier error...')

        else:




            elapsed_time = round(time.time() - self.startTime, 5)
            log.debug(f'Setup socket completed (gRPC mode), Elapsed time CONNECT: {elapsed_time}')

    def SendDirect(self, source_role_number, destination_role_number, msg_code, data, num_senders, wait_ready=False, round_id=-1):
        rcv_cnt = 0
        send_start = time.time()






        send_addr = self.addresses[destination_role_number]





        grpc_payload_bytes: Optional[int] = None
        if self.transport_kind == "grpc":
            if self._grpc_transport is None:

                self.SetupSocket()


            dst = int(destination_role_number)
            need_ready_wait = bool(wait_ready) or (dst not in self._grpc_ready_peers)
            ready_timeout = float(os.environ.get("FEDTOPK_GRPC_READY_TIMEOUT_S", "20"))


            grpc_payload_bytes = self._grpc_transport.send(
                destination_role_number,
                msg_code,
                data,
                round_id=round_id,
                wait_ready=need_ready_wait,
                ready_timeout=ready_timeout,
            )
            self._grpc_ready_peers.add(dst)
        else:
            get_queue_fxn_tmp = getattr(self.manager, 'get_q' + str(destination_role_number))
            get_queue_fxn_tmp().put([source_role_number, msg_code, data, time.time()])

        log.debug('Msg code: ' + str(msg_code) + ' at proc: ' + str(self.roleNumber))



        enable_metrics = os.environ.get("FEDTOPK_METRICS", "1") == "1"
        skip_pickle = (
            msg_code == 'MMB'
            or (msg_code in ('KV', 'KM', 'RF') and isinstance(data, (bytes, bytearray)))
        )
        if enable_metrics:
            if self.transport_kind == "grpc" and grpc_payload_bytes is not None:
                msg_size = int(grpc_payload_bytes)
            elif not skip_pickle:
                msg_pickle = pickle.dumps([msg_code, data], -1)
                msg_size = len(msg_pickle)
            else:
                try:
                    msg_size = len(pickle.dumps(data, -1))
                except Exception:
                    msg_size = 0
        else:
            msg_size = 0

        self.CommunicationMB += msg_size
        self._metrics_add_sent(msg_code, msg_size)




























        send_end = time.time()
        send_time = send_end - send_start


    def SendData(self, source_role_number, destination_role_number, msg_code, data, through_mix, num_senders, callback=None, wait_for_ack=False):














        future = self.send_thread_pool.submit(
            self._async_send_worker,
            source_role_number, destination_role_number, msg_code, data,
            through_mix, num_senders, callback, wait_for_ack
        )


        if callback:
            with self.send_locks['callbacks']:
                self.send_callbacks[id(future)] = callback

        return future

    def _async_send_worker(self, source_role_number, destination_role_number, msg_code, data, through_mix, num_senders, callback=None, wait_for_ack=False):



        try:

            if through_mix:



                if source_role_number < self.numberParties:
                    self.SendDirect(source_role_number, destination_role_number, msg_code, data, num_senders)

                elif source_role_number == (self.numberParticipants - 1):
                    self.SendDirect(self.roleNumber, destination_role_number, msg_code, data, num_senders)

                else:
                    self.SendDirect(self.roleNumber, self.roleNumber + 1, msg_code, data, num_senders)
            else:
                self.SendDirect(source_role_number, destination_role_number, msg_code, data, num_senders)


            if callback:
                try:
                    callback(True, msg_code, destination_role_number)
                except Exception as e:
                    log.debug(f"Callback execution failed: {e}")


            if wait_for_ack and msg_code in self.critical_message_types:
                self._wait_for_acknowledgment(msg_code, destination_role_number)

        except Exception as e:
            log.warning(f"Async send failed for {msg_code} to {destination_role_number}: {e}")
            if callback:
                try:
                    callback(False, msg_code, destination_role_number)
                except Exception as e:
                    log.debug(f"Error callback execution failed: {e}")

    def _wait_for_acknowledgment(self, msg_code, destination_role_number, timeout=5):



        ack_key = f"{msg_code}_{destination_role_number}"
        start_time = time.time()

        while time.time() - start_time < timeout:
            with self.send_locks['acks']:
                if ack_key in self.send_acks and self.send_acks[ack_key]:
                    del self.send_acks[ack_key]
                    return True
            time.sleep(0.01)

        log.debug(f"Acknowledgment timeout for {msg_code} to {destination_role_number}")
        return False

    def register_acknowledgment(self, msg_code, source_role_number):



        ack_key = f"{msg_code}_{source_role_number}"
        with self.send_locks['acks']:
            self.send_acks[ack_key] = True

    def SendDataSync(self, source_role_number, destination_role_number, msg_code, data, through_mix, num_senders):



        future = self.SendData(source_role_number, destination_role_number, msg_code, data, through_mix, num_senders)
        return future.result()

    def _use_beta_multiobject_optimization(self):
        return (
            getattr(self, "security_level", None) == "secure"
            and getattr(self, "partitionScheme", None) == "vertical"
            and int(getattr(self, "betaAccess", 1)) >= 2
        )

    def _process_next_pending_sx(self):






        try:
            if self.security_level == 'secure':
                if not self.checkID_barrier:
                    pending_len = len(self.sx_pending) if self._use_beta_multiobject_optimization() else len(self.msg_store)
                    if pending_len == 0:
                        return
                    self.checkID_barrier = True
                    if self._use_beta_multiobject_optimization():
                        next_entry = self.sx_pending.popleft()
                    else:
                        next_entry = self.msg_store[0]
                        self.msg_store.pop(0)
                    single_entry = [next_entry]
                    assert single_entry[0].encValueInvert is not None
                    mix_msg_data = self.ComparativeMixnetID(single_entry)
                    num_senders = 1
                    self.SendData(self.roleNumber, self.roleNumber + 1, 'ID', mix_msg_data, True, num_senders)


        except Exception as e:
            print(f"Error in _process_next_pending_sx: {e}")

    def on_heap_push_complete(self):




        try:
            if self.security_level == 'secure':

                self.checkID_barrier = False
                pending_len = len(self.sx_pending) if self._use_beta_multiobject_optimization() else len(self.msg_store)

                if pending_len > 0:
                    self._process_next_pending_sx()
                else:

                    if getattr(self, 'verticalMode', 'Prune') == 'NoPrune':
                        finish_no_prune_round(self)
                        return
                    smallest_entry = self.ID_store.peek() if hasattr(self, 'ID_store') else None
                    if smallest_entry is not None and self.TA is not None:
                        if os.environ.get("FEDTOPK_BETA_DIAG", "0") == "1" and hasattr(self.ID_store, "sorted_list"):
                            heap_diag = [(int(e.noEncID), None if e.value is None else int(e.value)) for e in self.ID_store.sorted_list]
                            log.debug(f'[HEAP_DIAG] before TK size={len(self.ID_store.sorted_list)} heap={heap_diag}')
                        threshold_entry = EntryStorage()
                        threshold_entry.encValue = self.TA
                        mix_msg_data = self.ComparativeMixnetScore([smallest_entry, threshold_entry])
                        num_senders = 1
                        self.SendData(self.roleNumber, self.roleNumber + 1, 'TK', mix_msg_data, True, num_senders)
                        elapsed_time = round(time.time() - self.startTime, 5)
                        log.debug(f'Elapsed time TK: {elapsed_time}')
        except Exception as e:
            print(f"Error in on_heap_push_complete: {e}")


    def RcvData(self, expected_connections=None, current_connections=None, expected_msg_codes=None):
        if expected_connections is None:
            expected_connections = self.exp_connects

        if current_connections is None:
            current_connections = self.connection_count

        timeout_counter = 0
        while current_connections < expected_connections:
            timeout_counter += 1

            if 1:


                if self.transport_kind == "grpc":
                    if self._inbox is None:

                        from transport.inbox import Inbox
                        self._inbox = Inbox()
                    env = self._inbox.get(msg_codes=expected_msg_codes)
                    msg_from = env.src
                    msg = env.msg_code
                    msg_data = env.payload

                    msg_time = env.send_time_unix_ns / 1e9
                else:
                    get_queue_fxn_tmp = getattr(self.manager, 'get_q' + str(self.roleNumber))
                    rcv_data = get_queue_fxn_tmp().get()

                    msg_from    = rcv_data[0]
                    msg         = rcv_data[1]
                    msg_data    = rcv_data[2]
                    msg_time    = rcv_data[3]

                self._last_message_code = msg
                self._last_message_at = time.monotonic()
                msg_flag                = 0
                try:
                    try:

                        log.debug(f"Msg rcv'd = {msg} at proc: {self.roleNumber}")
                    except:
                        pass


                    enable_metrics = os.environ.get("FEDTOPK_METRICS", "1") == "1"
                    skip_pickle = (
                        msg == 'MMB'
                        or (msg in ('KV', 'KM', 'RF') and isinstance(msg_data, (bytes, bytearray)))
                    )
                    if enable_metrics and not skip_pickle:
                        try:
                            recv_pickle = pickle.dumps([msg, msg_data], -1)
                            recv_size = len(recv_pickle)
                            latency_s = float(time.time() - float(msg_time))
                            self._metrics_add_recv(msg, recv_size, latency_s)
                        except Exception:
                            pass

                    if msg == 'QW':
                        self.queryWeights   = msg_data[0]
                        self.k              = msg_data[1]
                        if getattr(self, 'partitionScheme', None) == 'vertical':
                            configure_query(self, msg_data[2] if len(msg_data) > 2 else {})

                        self.register_acknowledgment(msg, msg_from)


                    elif msg in ('I3_COMPARE', 'I3_CHECK', 'I3_OPEN'):
                        from vertical_variant_i3 import forward
                        forward(self, msg_from, msg, msg_data)

                    elif (getattr(self, 'verticalMode', 'Prune') == 'VariantI2'
                          and msg in ('TA', 'SG') and self.is_round_leader()):
                        from vertical_variant_i2 import collect_round_input
                        self.register_acknowledgment(msg, msg_from)
                        collect_round_input(self, msg_from, msg, msg_data, env.round_id)

                    elif msg == 'ST':
                        msg_flag = 1
                        if self.is_round_leader():
                            marks = getattr(self, '_online_start_marks', None)
                            if marks is None:
                                marks = []
                                self._online_start_marks = marks
                            try:
                                marks.append(float(msg_data))
                                if len(marks) >= self.numberParties:
                                    self.online_start_time = max(marks)
                            except Exception:
                                pass

                    elif msg == 'BW':
                        if self.role == 'query_originator':
                            reports = getattr(self, '_bitwidth_reports', None)
                            if reports is None:
                                reports = []
                                self._bitwidth_reports = reports
                            reports.append((int(msg_data[0]), int(msg_data[1])))
                        else:
                            self.negotiatedScoreBitLen = int(msg_data[0])
                            self.negotiatedIdBitLen = int(msg_data[1])

                    elif msg == 'KV':
                        t_dec = time.time()
                        if is_entry_batch_binary(msg_data):
                            msg_data = decode_entry_batch(msg_data)
                            log.debug(f'[COMM] KV binary decode: {(time.time()-t_dec)*1000:.1f}ms at proc {self.roleNumber}')

                        log.debug(f'[DIAG] KV message received at proc: {self.roleNumber}, entry count: {len(msg_data)}, msg_store size: {len(self.msg_store)}')


                        if self.roleNumber >= self.numberParties and self.roleNumber < (self.numberParticipants - 1):


                            for msg_tmp in msg_data:
                                self.msg_store.append(msg_tmp)

                            log.debug(f'[DIAG] After adding KV, msg_store size: {len(self.msg_store)}, batchSize: {self.batchSize}')



                            expected_batch_size = 48
                            if self.batchSize is None and len(self.msg_store) >= expected_batch_size:
                                log.debug(f'[DIAG] batchSize not set yet, but msg_store has {len(self.msg_store)} entries (expected {expected_batch_size}), processing immediately at proc: {self.roleNumber}')

                                if self.security_level == 'secure':
                                    t_refresh_start = time.time()
                                    log.debug(f'[DIAG] RefreshMixnetBatch starting at proc: {self.roleNumber}, processing {len(self.msg_store)} entries (FULL BATCH, batchSize not set)')
                                    mix_msg_data = self.Mixnet.RefreshMixnetBatch(self, self.msg_store)
                                    log.debug(f'[DIAG] RefreshMixnetBatch completed at proc: {self.roleNumber}, took {time.time() - t_refresh_start:.5f}s')
                                else:
                                    mix_msg_data = self.msg_store

                                num_senders = 1
                                kv_out = mix_msg_data
                                if self.security_level == 'secure':
                                    t_enc = time.time()
                                    if isinstance(self.ElGamalInfo, ECElGamal):
                                        kv_out = encode_ec_entry_batch(mix_msg_data)
                                        log.debug(f'[COMM] EC KV binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                    else:
                                        kv_out = encode_entry_batch(mix_msg_data, self.ElGamalInfo.p)
                                        log.debug(f'[COMM] KV binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                self.SendData(self.roleNumber, self.roleNumber + 1, 'KV', kv_out, True, num_senders)
                                self.msg_store = []


                            elif self.batchSize is not None and len(self.msg_store) >= self.batchSize:






                                if not hasattr(self, 'protocol_start_time'):
                                    self.protocol_start_time = time.time()
                                    log.info(
                                        f'[PROTOCOL_START] First full KV batch at proc {self.roleNumber}: '
                                        f'protocol_online timer started '
                                        f'(wall={self.protocol_start_time - self.startTime:.3f}s from process start)'
                                    )

                                if self.security_level == 'secure':
                                    t_refresh_start = time.time()
                                    log.debug(f'[DIAG] RefreshMixnetBatch starting at proc: {self.roleNumber}, processing {len(self.msg_store)} entries (FULL BATCH)')
                                    mix_msg_data = self.Mixnet.RefreshMixnetBatch(self, self.msg_store)
                                    log.debug(f'[DIAG] RefreshMixnetBatch completed at proc: {self.roleNumber}, took {time.time() - t_refresh_start:.5f}s')
                                else:
                                    mix_msg_data = self.msg_store

                                num_senders = 1

                                kv_out = mix_msg_data
                                if self.security_level == 'secure':
                                    t_enc = time.time()
                                    if isinstance(self.ElGamalInfo, ECElGamal):
                                        kv_out = encode_ec_entry_batch(mix_msg_data)
                                        log.debug(f'[COMM] EC KV binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                    else:
                                        kv_out = encode_entry_batch(mix_msg_data, self.ElGamalInfo.p)
                                        log.debug(f'[COMM] KV binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                self.SendData(self.roleNumber, self.roleNumber + 1, 'KV', kv_out, True, num_senders)

                                self.msg_store = []


                        elif self.roleNumber == (self.numberParticipants - 1):

                            if self.security_level == 'secure':
                                t_refresh_start = time.time()
                                log.debug(f'[DIAG] RefreshMixnetBatch starting at proc: {self.roleNumber}, processing {len(msg_data)} entries')
                                mix_msg_data = self.Mixnet.RefreshMixnetBatch(self, msg_data)
                                log.debug(f'[DIAG] RefreshMixnetBatch completed at proc: {self.roleNumber}, took {time.time() - t_refresh_start:.5f}s')
                            else:
                                mix_msg_data = msg_data
                            num_senders = 1
                            destination_role_number = self.get_round_leader()

                            km_out = mix_msg_data
                            if self.security_level == 'secure':
                                t_enc = time.time()
                                if isinstance(self.ElGamalInfo, ECElGamal):
                                    km_out = encode_ec_entry_batch(mix_msg_data)
                                    log.debug(f'[COMM] EC KM binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                else:
                                    km_out = encode_entry_batch(mix_msg_data, self.ElGamalInfo.p)
                                    log.debug(f'[COMM] KM binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                            self.SendData(self.roleNumber, destination_role_number, 'KM', km_out, True, num_senders)
                        else:
                            self.aggregateTopK.append(msg_data)
                    elif msg == 'KM':
                        if is_entry_batch_binary(msg_data):
                            t_dec = time.time()
                            msg_data = decode_entry_batch(msg_data)
                            log.debug(f'[COMM] KM binary decode: {(time.time()-t_dec)*1000:.1f}ms at proc {self.roleNumber}')
                        self.aggregateTopK.append(msg_data)
                    elif msg == 'EK':
                        self.ElGamalPubKeys.append(msg_data)
                        if (
                            self.partitionScheme == 'horizontal'
                            and self.security_level == 'secure'
                            and os.environ.get("FEDTOPK_ENABLE_MASK_POOL", "0") == "1"
                            and hasattr(self, '_ensure_refresh_mask_pool')
                            and len(self.ElGamalPubKeys) >= (self.numberWorkers - 1)
                            and getattr(self, 'refresh_mask_pool', None) is None
                        ):
                            try:
                                import multiprocessing as _mp
                                warm_threads = int(
                                    os.environ.get(
                                        "FEDTOPK_REFRESH_THREADS",
                                        os.environ.get(
                                            "FEDTOPK_MMB_THREADS",
                                            str(_mp.cpu_count()),
                                        ),
                                    )
                                )
                                warm_size = int(os.environ.get("FEDTOPK_MASK_POOL_SIZE", "30000"))
                                self._ensure_refresh_mask_pool(
                                    initial_size=warm_size,
                                    num_threads=warm_threads,
                                    block=False,
                                )
                                log.info(
                                    f'[MaskPool] early async warm-up triggered at proc {self.roleNumber} '
                                    f'after EK convergence'
                                )
                            except Exception as exc:
                                log.warning(
                                    f'[MaskPool] early async warm-up failed at proc {self.roleNumber}: {exc}'
                                )

                        self.register_acknowledgment(msg, msg_from)
                    elif msg == 'PK':
                        self.PaillierPubKeys.append(msg_data)

                        self.register_acknowledgment(msg, msg_from)
                    elif msg == 'GP':
                        if not isinstance(msg_data, ECElGamal):
                            from security.elgamal_parameters import validate_parameters, PARAMETER_SET, SECURITY_BITS
                            if (getattr(msg_data, 'parameter_set', None) != PARAMETER_SET
                                    or getattr(msg_data, 'security_bits', None) != SECURITY_BITS):
                                raise ValueError('Unsupported ElGamal public parameter profile')
                            validate_parameters(msg_data.p, msg_data.q, msg_data.g)
                        self.ElGamalInfo     = msg_data

                        self.register_acknowledgment(msg, msg_from)
                    elif msg == 'MM':

                        if self.roleNumber <= (self.numberParticipants - 2) and (self.roleNumber != self.numberParties):
                            mix_msg_data = self.MultiplicativeMixnet(msg_data)
                            num_senders = 1
                            self.SendData(self.roleNumber, self.roleNumber + 1, 'MM', mix_msg_data, True, num_senders)


                        if self.roleNumber == (self.numberParticipants - 1):
                            mix_msg_data    = self.MultiplicativeMixnet(msg_data)



                            one_encoding = mix_msg_data[0]
                            zero_encoding = mix_msg_data[1]
                            gtFlag = False
                            assert len(one_encoding) == len(zero_encoding), (
                                f'[COMP] MM encoding length mismatch: '
                                f'len(one)={len(one_encoding)}, len(zero)={len(zero_encoding)}. '
                                f'All parties must use the same COMPARATOR_BIT_LEN.'
                            )
                            for i in range(0, len(one_encoding)):
                                if one_encoding[i][1] == zero_encoding[i][1]:
                                    gtFlag = True
                                    break
                            destination_role_number = self.get_round_leader()
                            num_senders = 1
                            self.SendData(self.roleNumber, destination_role_number, 'MM', gtFlag, True, num_senders)
                        else:
                            self.compare_vals = msg_data
                    elif msg == 'MMB':

                        t_dec = time.time()
                        if is_mmb_binary(msg_data):
                            mmb_decoded = decode_mmb_batch(msg_data)
                            log.debug(f'[COMM] MMB binary decode: {(time.time()-t_dec)*1000:.1f}ms at proc {self.roleNumber}')
                        else:
                            mmb_decoded = msg_data

                        _use_ec = isinstance(getattr(self, 'ElGamalInfo', None), ECElGamal)


                        if self.roleNumber <= (self.numberParticipants - 2) and (self.roleNumber != self.numberParties):
                            mix_batch_data = self.Mixnet.MultiplicativeMixnetBatch(self, mmb_decoded)
                            num_senders = 1
                            if _use_ec:
                                t_enc = time.time()
                                mmb_out = encode_ec_mmb_batch(mix_batch_data)
                                log.debug(f'[COMM] EC MMB binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                            else:
                                t_enc = time.time()
                                mmb_out = encode_mmb_batch(mix_batch_data, self.ElGamalInfo.p)
                                log.debug(f'[COMM] MMB binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                            self.SendData(self.roleNumber, self.roleNumber + 1, 'MMB', mmb_out, True, num_senders)


                        elif self.roleNumber == (self.numberParticipants - 1):
                            mix_batch_data = self.Mixnet.MultiplicativeMixnetBatch(self, mmb_decoded)

                            def _compute_match_ratio(pair):
                                ratio_encoding = pair[0]
                                for ct in ratio_encoding:
                                    if isinstance(ct[1], ECPoint):
                                        if ct[1].is_inf():
                                            return True
                                    elif ct[1] == 1:
                                        return True
                                return False

                            flags = [_compute_match_ratio(pair) for pair in mix_batch_data]

                            destination_role_number = self.get_round_leader()
                            num_senders = 1
                            self.SendData(self.roleNumber, destination_role_number, 'MMB', flags, True, num_senders)


                        else:
                            if not isinstance(mmb_decoded, list) or any(not isinstance(x, bool) for x in mmb_decoded):
                                raise RuntimeError(
                                    f'[MMB] Moderator received invalid payload type: '
                                    f'{type(msg_data).__name__}'
                                )
                            pending = getattr(self, '_mmb_pending_flags', None)
                            if pending is not None:
                                pending.extend(mmb_decoded)
                            else:
                                self.compare_vals = mmb_decoded
                    elif msg == 'RF':
                        if is_entry_batch_binary(msg_data):
                            t_dec = time.time()
                            msg_data = decode_entry_batch(msg_data)
                            log.debug(f'[COMM] RF binary decode: {(time.time()-t_dec)*1000:.1f}ms at proc {self.roleNumber}')







                        if self.roleNumber <= (self.numberParticipants - 2) and (self.roleNumber != self.numberParties):
                            if self.security_level == 'secure':
                                mix_msg_data = self.Mixnet.RefreshMixnetBatch(self, msg_data)
                            else:
                                mix_msg_data = msg_data
                            num_senders = 1
                            rf_out = mix_msg_data
                            if self.security_level == 'secure':
                                t_enc = time.time()
                                if isinstance(self.ElGamalInfo, ECElGamal):
                                    rf_out = encode_ec_entry_batch(mix_msg_data)
                                    log.debug(f'[COMM] EC RF binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                else:
                                    rf_out = encode_entry_batch(mix_msg_data, self.ElGamalInfo.p)
                                    log.debug(f'[COMM] RF binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                            self.SendDirect(self.roleNumber, self.roleNumber + 1, 'RF', rf_out, num_senders)
                        elif self.roleNumber == (self.numberParticipants - 1):
                            if self.security_level == 'secure':
                                mix_msg_data = self.Mixnet.RefreshMixnetBatch(self, msg_data)
                            else:
                                mix_msg_data = msg_data
                            destination_role_number = self.get_round_leader()
                            num_senders = 1
                            rf_out = mix_msg_data
                            if self.security_level == 'secure':
                                t_enc = time.time()
                                if isinstance(self.ElGamalInfo, ECElGamal):
                                    rf_out = encode_ec_entry_batch(mix_msg_data)
                                    log.debug(f'[COMM] EC RF binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                                else:
                                    rf_out = encode_entry_batch(mix_msg_data, self.ElGamalInfo.p)
                                    log.debug(f'[COMM] RF binary encode: {(time.time()-t_enc)*1000:.1f}ms at proc {self.roleNumber}')
                            self.SendDirect(self.roleNumber, destination_role_number, 'RF', rf_out, num_senders)
                        else:

                            self._rf_pending = msg_data
                    elif msg == 'XX':

                        self.RcvCheck += 1

                        if self.roleNumber < self.numberParties:

                            if self.RcvCheck == self.numberParties:
                                self.RcvStatus = False
                        else:
                            if self.RcvCheck == self.numberParties:
                                self.RcvStatus = False
                    elif msg == 'QR':

                        self.register_acknowledgment(msg, msg_from)
                        is_cipher_payload = (
                            isinstance(msg_data, list)
                            and len(msg_data) > 0
                            and isinstance(msg_data[0], (list, tuple))
                            and len(msg_data[0]) >= 2
                        )
                        if self.partitionScheme == 'horizontal':

                            if self.roleNumber <= (self.numberParticipants - 2) and (self.roleNumber > self.numberParties):
                                if self.security_level == 'secure' and is_cipher_payload:
                                    mix_msg_data = self.DecryptionMixnet(msg_data)
                                else:
                                    mix_msg_data = msg_data
                                num_senders = 1
                                self.SendData(self.roleNumber, self.roleNumber + 1, 'QR', mix_msg_data, True, num_senders)


                            elif self.roleNumber == (self.numberParticipants - 1):
                                if self.security_level == 'secure' and is_cipher_payload:
                                    mix_msg_data = self.DecryptionMixnet(msg_data)
                                    query_return = []
                                    for ind in range(0, self.k):
                                        query_return.append(mix_msg_data[ind][1])
                                else:
                                    query_return = msg_data
                                num_senders             = 1
                                for p in range(0, self.numberParties):
                                    destination_role_number = p
                                    self.SendData(self.roleNumber, destination_role_number, 'QR', query_return, True, num_senders)
                            else:
                                self.topKreturn = msg_data
                        elif self.partitionScheme == 'vertical':
                            if self.roleNumber < (self.numberParticipants - 1) and self.roleNumber > self.numberParties:
                                if self.security_level == 'secure' and is_cipher_payload:
                                    mix_msg_data = self.DecryptionMixnet(msg_data)
                                else:
                                    mix_msg_data = msg_data

                                num_senders = 1
                                self.SendData(self.roleNumber, self.roleNumber + 1, 'QR', mix_msg_data, True, num_senders)


                            elif self.roleNumber == (self.numberParticipants - 1):
                                if self.security_level == 'secure' and is_cipher_payload:
                                    mix_msg_data = self.DecryptionMixnet(msg_data)
                                query_return = []
                                if self.security_level == 'secure' and is_cipher_payload:
                                    for ind in range(0, self.k):
                                        query_return.append(mix_msg_data[ind][1])
                                else:
                                    query_return = msg_data

                                num_senders = 1
                                for p in range(0, self.numberParties):
                                    destination_role_number = p


                                    self.SendDirect(self.roleNumber, p, 'QR', query_return, num_senders)
                                    self.calc_data_size([self.roleNumber, 'QR', query_return])
                            else:
                                log.info('Received QR at proc: ' + str(self.roleNumber))
                                self.topKreturn  = msg_data
                                self.checkTA     = False
                    elif msg == 'TA':
                        log.debug('Msg rcvd: TA, proc: ' + str(self.roleNumber))

                        self.register_acknowledgment(msg, msg_from)


                        if self.is_round_leader():
                            for msg_tmp in msg_data:
                                self.msg_store.append(msg_tmp)

                            if self.batchSize is not None and len(self.msg_store) >= self.batchSize:

                                if self.security_level == 'secure':

                                    self.TA = self.AdditiveMixnetTA(self.msg_store)[0].encValue

                                elif self.security_level == 'nonsecure':

                                    sum_val = 0
                                    for msg in self.msg_store:
                                        sum_val += msg.value
                                    self.TA = sum_val
                                    log.debug(f"TA sum: {self.TA} at proc: {self.roleNumber}")


                                self.msg_store = []
                                self.sum_val = [1, 1]
                                self.sum_val_noEnc = 0


                                if self.transport_kind == "manager":
                                    try:
                                        log.debug(f'Moderator waiting at barrier1 after TA: proc {self.roleNumber}')
                                        self.manager.wait1().wait()
                                        self.checkID_barrier = False
                                        self.countIDs = 0
                                        log.debug(f'Moderator passed barrier1 after TA: proc {self.roleNumber}')
                                    except BrokenBarrierError:
                                        log.debug('barrier1 err in TA processing')
                                        pass
                                else:
                                    self.checkID_barrier = False
                                    self.countIDs = 0
                    elif msg == 'TM':

                        log.debug('Msg: TM (deprecated), proc: ' + str(self.roleNumber))
                        pass
                    elif msg == 'IS':

                        for item in msg_data:
                            if item.newID:

                                if self.security_level == 'secure':

                                    if len(self.ID_store.sorted_list) == 0:
                                        self.ID_store.insert(item)
                                        self.on_heap_push_complete()
                                        continue
                                    else:

                                        mix_msg_data = self.ComparativeMixnetScoreBatch(item)
                                        num_senders  = 1
                                        self.SendData(self.roleNumber, self.roleNumber + 1, 'CM', mix_msg_data, True, num_senders)


                            else:
                                self.on_heap_push_complete()







                    elif msg == 'CM':



                        if self.roleNumber < (self.numberParticipants - 1):

                            mix_msg_data = self.ComparativeMixnetScoreBatch(msg_data)
                            num_senders  = 1

                            self.SendData(self.roleNumber, self.roleNumber + 1, 'CM', mix_msg_data, True, num_senders)

                        elif self.roleNumber == (self.numberParticipants - 1):


                            mix_msg_data = self.ComparativeMixnetScoreBatch(msg_data)
                            destination_role_number = self.get_round_leader()

                            num_senders  = 1
                            self.SendData(self.roleNumber, destination_role_number, 'CQ', mix_msg_data, True, num_senders)

                    elif msg == 'CQ':

                        try:

                            if not msg_data:
                                self.on_heap_push_complete()
                                continue

                            new_entry = EntryStorage()
                            new_entry.ID = msg_data[0].ID
                            new_entry.noEncID = msg_data[0].noEncID
                            new_entry.encValue = msg_data[0].encValue
                            new_entry.encValueInvert = msg_data[0].encValueInvert
                            new_entry.value = msg_data[0].value


                            comparison_result = []
                            for i, diff_score in enumerate(msg_data):
                                is_smaller = diff_score.equalityCheck < 0
                                comparison_result.append(is_smaller)



                            self.ID_store.insert_comparison_result(new_entry, comparison_result)
                            if os.environ.get("FEDTOPK_BETA_DIAG", "0") == "1" and hasattr(self.ID_store, "sorted_list"):
                                heap_diag = [(int(e.noEncID), None if e.value is None else int(e.value)) for e in self.ID_store.sorted_list]
                                log.debug(
                                    f'[HEAP_DIAG] after CQ insert id={new_entry.noEncID} '
                                    f'value={new_entry.value} comparisons={comparison_result} heap={heap_diag}'
                                )
                            self.on_heap_push_complete()
                        except Exception as e:
                            print(f"Error forwarding CQ to heap: {e}")

                    elif msg == 'RG':

                        self.Gamma += msg_data
                        if self.roleNumber == (self.numberParticipants - 1):
                            log.debug('[SCORE_MASK_DIAG] Gamma-derived magnitude redacted at proc: ' + str(self.roleNumber))
                    elif msg == 'RS':

                        c0, c1                              = msg_data[0], msg_data[1]
                        sum_val_tmp                         = [1, 1]
                        sum_val_tmp[0], sum_val_tmp[1]      = self.sum_val[0] * c0, self.sum_val[1] * c1
                        self.sum_val[0], self.sum_val[1]    = gmpy2.f_mod(sum_val_tmp[0], self.ElGamalInfo.p), gmpy2.f_mod(sum_val_tmp[1], self.ElGamalInfo.p)



                        self.sum_val_noEnc  += msg_data[2]


                        if not self.is_round_leader():
                            self.genDistRandNum()
                    elif msg == 'GK':
                        pass



















                    elif msg == 'PQ':

                        self.pir_queries.append(msg_data)





                    elif msg == 'PR':

                        if self.security_level == 'secure':
                            reply_deserial      = self.pir_client.deserialize_reply(msg_data[1])
                            elems               = self.pir_client.decode_reply(reply_deserial, self.offset)
                            c0, c1              = self.pir_to_encrypted_pair(elems)
                            sum_tmp             = [self.currentIDsum[0] * c0, self.currentIDsum[1] * c1]
                            self.currentIDsum   = sum_tmp
                        elif self.security_level == 'nonsecure':

                            self.currentIDsum += msg_data[1]






                    elif msg == 'SG':

                        self.register_acknowledgment(msg, msg_from)

                        if self.is_round_leader():

                            for msg_tmp in msg_data:
                                self.msg_store.append(msg_tmp)
                            sg_batch_size = getattr(self, 'sgBatchSize', self.batchSize)
                            if sg_batch_size is not None and len(self.msg_store) >= sg_batch_size:
                                if self._use_beta_multiobject_optimization():

                                    batch_copy = self.msg_store
                                else:
                                    batch_copy = list(self.msg_store)
                                self.msg_store = []
                                self.sum_val = [1, 1]
                                self.sum_val_noEnc = 0

                                def _process_and_forward_sg_first(batch=batch_copy):
                                    if self.security_level == 'secure':
                                        mix_msg_data = self.AdditiveMixnet(batch)
                                    else:
                                        mix_msg_data = batch
                                    num_senders = 1

                                    self.SendData(self.roleNumber, self.roleNumber + 1, 'SG', mix_msg_data, True, num_senders)

                                _process_and_forward_sg_first()

                        elif self.roleNumber < (self.numberParticipants - 1) and self.roleNumber > self.numberParties:
                            def _forward_sg_mid(msg_data_local=msg_data):
                                if self.security_level == 'secure':
                                    mix_msg_data = self.AdditiveMixnet(msg_data_local)
                                else:
                                    mix_msg_data = msg_data_local
                                num_senders = 1
                                self.SendData(self.roleNumber, self.roleNumber + 1, 'SG', mix_msg_data, True, num_senders)
                            self.sum_val = [1, 1]
                            self.sum_val_noEnc = 0
                            _forward_sg_mid()

                        elif self.roleNumber == (self.numberParticipants - 1):
                            def _send_sx(msg_data_local=msg_data):
                                if self.security_level == 'secure':
                                    mix_msg_data = self.AdditiveMixnet(msg_data_local)
                                else:
                                    mix_msg_data = msg_data_local
                                num_senders             = 1
                                destination_role_number = self.get_round_leader()
                                self.SendData(self.roleNumber, destination_role_number, 'SX', mix_msg_data, False, num_senders)
                                elapsed_time = round(time.time() - self.startTime, 5)
                                log.debug(f'Elapsed time SX: {elapsed_time}')
                            self.sum_val = [1, 1]
                            self.sum_val_noEnc = 0
                            _send_sx()
                    elif msg == 'SX':
                        if getattr(self, 'verticalMode', 'Prune') == 'VariantI3':
                            from vertical_variant_i3 import collect
                            collect(self, msg_from, msg_data)
                            current_connections += 1
                            continue

                        if self._use_beta_multiobject_optimization() and self.security_level == 'secure':
                            for entry_tmp in msg_data:
                                self.sx_pending.append(entry_tmp)
                        else:
                            for entry_tmp in msg_data:
                                self.msg_store.append(entry_tmp)


                        if self.batchSize is not None and len(self.msg_store) >= self.batchSize and self.security_level == 'nonsecure':
                            for entry_tmp in self.msg_store:

                                    entry_id = entry_tmp.noEncID
                                    entry_tmp.value = entry_tmp.encValue
                                    if entry_id not in self.ID_set:
                                        self.ID_set.add(entry_id)
                                        if len(self.ID_store) < self.k:
                                            heapq.heappush(self.ID_store, entry_tmp)
                                        else:
                                            if entry_tmp.value > self.ID_store[0].value:
                                                heapq.heapreplace(self.ID_store, entry_tmp)
                            print(f"self.TA = {self.TA}")

                            smallest_entry = self.ID_store[0]
                            print(f"Smallest entry in heap: ID={smallest_entry.noEncID}, value={smallest_entry.value}")
                            if getattr(self, 'verticalMode', 'Prune') == 'NoPrune':
                                finish_no_prune_round(self)
                            elif self.TA <= smallest_entry.value and len(self.ID_store) == self.k:
                                self.thresholdCheck = True
                            else:
                                self.thresholdCheck = False
                            self.checkTA = False





                            self.msg_store = []
                        elif self.security_level == 'secure':

                            self._process_next_pending_sx()





                    elif msg == 'ID':
                        if self.security_level == 'secure':
                            mix_msg_data = self.ComparativeMixnetID(msg_data)
                        elif self.security_level == 'nonsecure':
                            mix_msg_data = msg_data

                        if self.roleNumber < (self.numberParticipants - 1) and self.roleNumber > self.numberParties:
                            num_senders  = 1
                            self.SendData(self.roleNumber, self.roleNumber + 1, 'ID', mix_msg_data, True, num_senders)
                        elif self.roleNumber == (self.numberParticipants - 1):
                            num_senders             = 1

                            destination_role_number = self.get_round_leader()
                            self.SendData(self.roleNumber, destination_role_number, 'IS', mix_msg_data, False, num_senders)

                    elif msg == 'TK':
                        if self.roleNumber < (self.numberParticipants - 1) and self.roleNumber > self.numberParties:
                            mix_msg_data = self.ComparativeMixnetScore(msg_data)
                            num_senders  = 1
                            self.SendData(self.roleNumber, self.roleNumber + 1, 'TK', mix_msg_data, True, num_senders)
                        elif self.roleNumber == (self.numberParticipants - 1):
                            mix_msg_data = self.ComparativeMixnetScore(msg_data)
                            num_senders  = 1
                            destination_role_number = self.get_round_leader()
                            self.SendData(self.roleNumber, destination_role_number, 'KX', mix_msg_data, True, num_senders)
                    elif msg == 'KX':
                        initial_beta1_bulk_round = (
                            getattr(self, 'partitionScheme', None) == 'vertical'
                            and self.security_level == 'secure'
                            and int(getattr(self, 'betaAccess', 1)) == 1
                            and int(getattr(self, 'numRounds', 0)) == 0
                        )
                        if initial_beta1_bulk_round:



                            self.thresholdCheck = False
                        elif len(self.ID_store.sorted_list) == self.ID_store.k and msg_data[0].encValue <= 0:
                            self.thresholdCheck = True
                        else:
                            self.thresholdCheck = False
                        self.checkTA = False

                    elif msg == 'TR':
                        log.debug('Msg TR, algo continues at proc: ' + str(self.roleNumber))
                        self.set_protocol_round(self.get_protocol_round() + 1)

                    elif msg == 'LS':


                        if isinstance(msg_data, dict):
                            try:
                                handoff_round = int(msg_data.get("round", self.get_protocol_round()))
                                if handoff_round >= self.get_protocol_round():
                                    if hasattr(self, "ID_store") and hasattr(self.ID_store, "sorted_list"):
                                        self.ID_store.sorted_list = list(msg_data.get("id_store", []))
                                    if hasattr(self, "ID_set"):
                                        self.ID_set = set(msg_data.get("id_set", []))
                                    self.TA = msg_data.get("ta", getattr(self, "TA", None))
                                    self.msg_store = []
                                    self.sx_pending.clear()
                                    self.checkID_barrier = False
                                    self.countIDs = 0
                            except Exception:
                                pass

                    elif msg == 'PQ':
                        pass
                        log.debug('Msg PQ, algo continues at proc: ' + str(self.roleNumber))

                    elif msg == 'PR':
                        pass
                        log.debug('Msg PR, algo continues at proc: ' + str(self.roleNumber))

                    if not msg_flag:
                        current_connections += 1

                except EOFError as e:
                    log.debug('exception01')
                    log.debug(e)











        self.connection_count += expected_connections

    def cleanup(self):



        log.debug(f"Cleaning up resources at proc: {self.roleNumber}")


        if hasattr(self, 'send_thread_pool'):
            self.send_thread_pool.shutdown(wait=True)
            log.debug(f"Send thread pool shutdown at proc: {self.roleNumber}")


        if hasattr(self, 'message_thread_pool'):
            self.message_thread_pool.shutdown(wait=True)
            log.debug(f"Message thread pool shutdown at proc: {self.roleNumber}")


        try:
            if getattr(self, "_grpc_transport", None) is not None:
                self._grpc_transport.stop_server(grace_s=1.0)
                self._grpc_transport = None
        except Exception as e:
            log.debug(f"gRPC transport cleanup failed at proc {self.roleNumber}: {e}")

        log.debug(f"Cleanup completed at proc: {self.roleNumber}")
