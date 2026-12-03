import numpy as np
import gmpy2
import time
import sys
from threading import BrokenBarrierError, Lock
import multiprocessing as mp
import logging
import datetime
import os
import pickle
import random
import heapq
import socket
import traceback


from manager import get_ServerManager
from security.elgamal import ElGamal
from security.paillier import Paillier
from vertical_compare_security import (
    derive_budget,
    derive_paillier_bits_for_outer,
    required_paillier_bits,
    assert_protocol_invariants,
)
from security.ec_elgamal import ECElGamal, ECPoint, ECEKey
from mixnet_helper import Mixnet
from messages import paillier_send, elgamal_send, EntryStorage
from communication_helper import CommunicationEnvironment
from debug_flags import DEBUG_SORT_ORACLE
from mixnet_heap import MixnetSortedList
from mmb_codec import encode_mmb_batch, encode_entry_batch, encode_ec_entry_batch, encode_ec_mmb_batch, is_mmb_binary
from round_coordinator import RoundCoordinator
from vertical_ablation import configured_mode
from protocol_progress import ProtocolProgress
from seed_control import deterministic_enabled, gmp_random_state, seed_process




log = logging.getLogger('fedtopk')
rand = gmp_random_state("worker", "module") if deterministic_enabled() else gmpy2.random_state(hash(gmpy2.random_state()))

class Worker(CommunicationEnvironment):
    def __init__(self, role_number, role, partition_scheme, security_level, CommEnv, ElGamalInfo=None, PaillierInfo=None, startTime=None, beta_access=None):
        super().__init__(
            CommEnv.addresses,
            CommEnv.numberParties,
            CommEnv.numberWorkers,
            CommEnv.roles,
            transport_kind=getattr(CommEnv, "transport_kind", "manager"),
        )
        self.socket             = None
        self.roleNumber         = role_number
        self.role               = role
        self.partitionScheme    = partition_scheme
        self.verticalMode       = configured_mode(partition_scheme)
        self.security_level     = security_level
        self.queryWeights       = None
        self.k                  = None
        self.thresholdCheck     = False
        self.sendData           = None
        self.topKreturn         = None
        self.CommunicationMB    = 0


        self.connection_count   = 0
        self.exp_connects       = None
        self.RcvStatus          = False
        self.RcvCheck           = 0
        self.checkTA            = True
        self.manager            = None
        self.queue              = None
        self.barrier2           = None
        self.checkID_barrier    = False
        self.checkTA_barrier    = False
        self.countIDs           = 0


        self.ElGamalInfo        = ElGamalInfo
        self.ElGamalPubKeys     = []
        self.PaillierInfo       = PaillierInfo
        self.PaillierPubKeys    = []

        self.PaillierHelper     = Paillier(1)


        self.batchSize          = None
        self.msg_store          = []
        self.Mixnet             = Mixnet()
        self.compare_vals       = None
        self.aggregateTopK      = []
        if beta_access is None:
            beta_access = int(os.environ.get("FEDTOPK_BETA_ACCESS", "1"))
        self.betaAccess         = max(1, int(beta_access))
        beta_sg_default = self.betaAccess
        self.betaSgPerParty     = max(
            1,
            min(
                self.betaAccess,
                int(os.environ.get("FEDTOPK_BETA_SG_PER_PARTY", str(beta_sg_default))),
            ),
        )


        if self.is_round_leader():
            self.num_process    = 2
        else:
            self.num_process    = 1




        self.randNumInit        = 0
        self.randNum_tmp        = 0
        self.randNumInitFlag    = False
        self.u_half             = 0
        self.sum_send_val       = 0
        self.sum_val_noEnc      = 0
        self.sum_val            = [1,1]
        self.PaillierSend       = None
        self.Gamma              = 0


        self.startTime          = startTime
        self.offline_time_total = 0.0
        self.numRounds          = 0


        if self.security_level == 'secure':
            self.ID_store           = None
        else:
            self.ID_store           = []
            self.ID_set             = set()
        self.TA                 = None
        self.round_coordinator  = RoundCoordinator(self)


        self._queue_factories   = {}

    def _record_offline_time(self, seconds):
        try:
            self.offline_time_total += max(0.0, float(seconds))
        except Exception:
            pass

    def q(self, index):






        if getattr(self, 'queues', None) is None:
            if self.transport_kind == "manager":
                log.debug(f"queues is None in Worker.q({index}); attempting lazy connect to manager")
                try:
                    self.connect_to_manager()
                except Exception as e:
                    tb = traceback.format_exc()
                    log.debug('Lazy connect_to_manager failed in Worker:')
                    log.debug(tb)
                    raise RuntimeError("Queue not initialized and lazy connect failed: " + str(e))
            else:
                raise RuntimeError(f"Queue access in gRPC mode not supported (tried to access q({index}))")


        if index in self._queue_factories:
            return self._queue_factories[index]

        try:

            queue_factory = getattr(self.manager, f'get_q{index}')
            self._queue_factories[index] = queue_factory
            return queue_factory
        except Exception as e:
            log.debug(f"Failed to return queue factory for index {index} in Worker.q: {e}")
            raise

    def calc_data_size(self, msg):



        msg_pickle = pickle.dumps(msg, -1)
        msg_size = len(msg_pickle)
        self.CommunicationMB += msg_size

    def _probe_manager_socket(self, addr):



        try:
            if isinstance(addr, tuple) and len(addr) == 2:
                host, port = addr
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                try:
                    s.connect((host, int(port)))
                    s.close()
                    return True, f"TCP connect to {host}:{port} succeeded"
                except Exception as e:
                    return False, f"TCP connect to {host}:{port} failed: {e}"
            else:
                return False, f"Address is not a (host, port) tuple: {repr(addr)}"
        except Exception as e:
            return False, f"Probe error: {e}"

    def connect_to_manager(self):

        try:
            log.debug('manager address raw = ' + str(self.addresses[-1]) + ' type=' + str(type(self.addresses[-1])))
        except Exception:
            log.debug('manager address not available')

        self.manager = get_ServerManager(self.addresses[-1], self.numberParties, self.numberWorkers, self.role)
        count = 0
        while True:
            try:
                log.debug('Trying to connect to manager, proc: ' + str(self.roleNumber))
                try:

                    ok, msg = self._probe_manager_socket(self.addresses[-1])

                except Exception as e:
                    log.debug('Manager socket probe exception: ' + str(e))

                self.manager.connect()

                try:
                    self.queues = self.manager.get_queues()

                except Exception as e:
                    log.debug('Failed to retrieve get_queues from manager: ' + str(e))

                break
            except Exception as e:

                tb = traceback.format_exc()
                log.debug('Manager connection error:')



                time.sleep(2)
                count += 1
                if count > 30:
                    log.debug('Giving up after 30 retries connecting to manager')
                    raise


    def DistributeKeys(self):
        t_dist_start = time.time()
        log.debug(f'[PERF] DistributeKeys starting at proc: {self.roleNumber}')

        self.connection_count = 0

        if self.partitionScheme == 'horizontal':
            self.exp_connects = (self.roleNumber - self.numberParties)
            if self.roleNumber > self.numberParties:
                t_pre_recv = time.time()
                self.RcvData(expected_msg_codes=('EK',))
                log.debug(f'[PERF] Pre-send RcvData took {time.time() - t_pre_recv:.5f}s at proc: {self.roleNumber}')











        num_senders = 1

        t_send_start = time.time()
        for role_num in range(self.numberParticipants):
            if role_num != self.roleNumber:
                if self.partitionScheme == 'horizontal':
                    self.SendData(self.roleNumber, role_num, 'EK', self.ElGamalInfo.get_ekey(), False, num_senders)
                elif self.partitionScheme == 'vertical':
                    key_tmp     = self.ElGamalInfo.get_ekey()
                    key_send    = [self.roleNumber, key_tmp.k]



                    log.debug(f'Sending EK via SendDirect at proc: {self.roleNumber}')

                    wait_for_ready = (self.transport_kind == "grpc")
                    self.SendDirect(self.roleNumber, role_num, 'EK', key_send, num_senders=1, wait_ready=wait_for_ready)
                    self.calc_data_size([self.roleNumber, 'EK', key_send])



                if self.roleNumber == (self.numberParticipants - 1):
                    if self.partitionScheme == 'vertical':
                        PaillierSend = paillier_send()
                        PaillierSend.pkey = self.PaillierInfo.get_pkey()


                        wait_for_ready = (self.transport_kind == "grpc")
                        self.SendDirect(self.roleNumber, role_num, 'PK', PaillierSend, num_senders=1, wait_ready=wait_for_ready)
                        self.calc_data_size(PaillierSend)

                    if role_num < self.numberParties:
                        if isinstance(self.ElGamalInfo, ECElGamal):
                            gp_payload = ECElGamal()
                        else:
                            gp_payload = elgamal_send()
                            gp_payload.g, gp_payload.p = self.ElGamalInfo.g, self.ElGamalInfo.p
                            gp_payload.q = self.ElGamalInfo.q
                            gp_payload.security_bits = self.ElGamalInfo.security_bits
                            gp_payload.parameter_set = self.ElGamalInfo.parameter_set
                        wait_for_ready = (self.transport_kind == "grpc")
                        self.SendDirect(self.roleNumber, role_num, 'GP', gp_payload, num_senders=1, wait_ready=wait_for_ready)
                        self.calc_data_size([self.roleNumber, 'GP', gp_payload])

        log.debug(f'[PERF] DistributeKeys send phase took {time.time() - t_send_start:.5f}s at proc: {self.roleNumber}')



        if self.partitionScheme == 'horizontal':
            msg_count = self.numberWorkers - 1
        elif self.partitionScheme == 'vertical':
            if self.roleNumber == (self.numberParticipants - 1):
                msg_count = self.numberWorkers - 1
            else:
                msg_count = self.numberWorkers
        else:
            msg_count = self.numberWorkers - 1


        t_recv_start = time.time()


        if self.partitionScheme == 'horizontal':
            expected_ek = self.numberWorkers - 1
            while len(self.ElGamalPubKeys) < expected_ek:
                self.RcvData(expected_connections=1, current_connections=0, expected_msg_codes=('EK',))
        else:

            for rcv_count in range(msg_count):
                self.connection_count = rcv_count
                self.exp_connects = rcv_count + 1
                self.RcvData(expected_msg_codes=('EK', 'PK', 'GP'))


        log.debug(f'[PERF] DistributeKeys recv phase took {time.time() - t_recv_start:.5f}s at proc: {self.roleNumber}')
        log.debug(f'[PERF] DistributeKeys total took {time.time() - t_dist_start:.5f}s at proc: {self.roleNumber}')

    def MultiplicativeMixnet(self, inputMessage):
        return self.Mixnet.MultiplicativeMixnet(self, inputMessage)

    def RefreshMixnet(self, inputMessage):
        return self.Mixnet.RefreshMixnet(self, inputMessage)

    def DecryptionMixnet(self, inputMessage):
        return self.Mixnet.DecryptionMixnet(self, inputMessage)

    def AdditiveMixnetTA(self, inputMessage):
        return self.Mixnet.AdditiveMixnetTA(self, inputMessage)

    def AdditiveMixnet(self, inputMessage):
        return self.Mixnet.AdditiveMixnet(self, inputMessage)

    def ComparativeMixnetID(self, inputMessage):

        return self.Mixnet.ComparativeMixnetID(self, inputMessage)


    def ComparativeMixnetScore(self, inputMessage):
        return self.Mixnet.ComparativeMixnetScore(self, inputMessage)

    def ComparativeMixnetScoreBatch(self, inputMessage):
        return self.Mixnet.ComparativeMixnetScoreBatch(self, inputMessage)

    def quickSelect(self, data):


















        n = len(data)
        if self.k is None:
            raise RuntimeError('[QS] k not set on moderator')
        k = self.k
        if n <= k:
            return list(data)

        if not (hasattr(self, 'ElGamalInfo') and getattr(self.ElGamalInfo, 'p', None) is not None):
            raise RuntimeError('[QS] Secure comparator requires ElGamalInfo.p at moderator')
        use_ec = isinstance(self.ElGamalInfo, ECElGamal)
        p = self.ElGamalInfo.p

        use_refresh_in_qs = os.environ.get("FEDTOPK_QS_USE_REFRESH", "0") == "1"



        if use_refresh_in_qs and os.environ.get("FEDTOPK_ENABLE_MASK_POOL", "0") == "1":
            try:
                t_warm = time.time()
                self._ensure_refresh_mask_pool()
                t_warm = time.time() - t_warm
                if t_warm > 0.01:
                    log.info(f'[QS] moderator mask-pool warm-up took {t_warm:.2f}s')
            except Exception as exc:
                log.warning(f'[QS] mask-pool warm-up failed (fallback to powmod): {exc}')


        t_inv_start = time.time()
        self._precompute_zero_inverses(data, use_ec, p)
        t_inv_elapsed = time.time() - t_inv_start
        log.debug(f'[QS_DIAG] ZeroEncoding inverses precomputed in {t_inv_elapsed:.5f}s')


        debug_oracle = DEBUG_SORT_ORACLE
        has_plain_values = all(getattr(entry, "value", None) is not None for entry in data)
        oracle_topk_ids = None
        if debug_oracle and has_plain_values:
            oracle_topk_ids = set(id(e) for e in sorted(data, key=lambda x: x.value)[-k:])

        confirmed = []
        cands = list(data)
        need = k

        t_total_start = time.time()
        cumul_build = 0.0
        cumul_mmb = 0.0
        cumul_comm = 0.0
        cumul_refresh = 0.0
        rounds = 0
        total_compares = 0

        while need > 0:
            if len(cands) < need:
                raise RuntimeError(
                    f'[QS] invariant broken: len(cands)={len(cands)} < need={need}'
                )

            if len(cands) == need:
                confirmed.extend(cands)
                cands = []
                break

            rounds += 1
            pivot_idx = random.randrange(len(cands))
            pivot = cands[pivot_idx]
            rest = cands[:pivot_idx] + cands[pivot_idx + 1:]

            t_build_start = time.time()
            mmb_pairs = self._build_pivot_batch(pivot, rest, use_ec, p)
            cumul_build += time.time() - t_build_start

            t_mmb_start = time.time()
            flags, t_comm = self._mmb_roundtrip(mmb_pairs, use_ec, p)
            cumul_mmb += (time.time() - t_mmb_start) - t_comm
            cumul_comm += t_comm
            total_compares += len(flags)

            if len(flags) != len(rest):
                raise RuntimeError(
                    f'[QS] round {rounds}: expected {len(rest)} flags, got {len(flags)}'
                )


            G = [rest[i] for i, f in enumerate(flags) if f]

            if debug_oracle and has_plain_values:
                oracle_flags = [rest[i].value > pivot.value for i in range(len(rest))]
                step_mismatch = sum(1 for idx in range(len(flags)) if bool(flags[idx]) != oracle_flags[idx])
                log.debug(
                    f'[QS_DIAG] round={rounds} secure_true={sum(1 for f in flags if f)} '
                    f'oracle_true={sum(1 for f in oracle_flags if f)} mismatch={step_mismatch}'
                )

            if len(G) >= need:

                t_ref = time.time()
                if use_refresh_in_qs:
                    cands = self._refresh_partition(G)
                else:
                    cands = list(G)
                    random.shuffle(cands)
                cumul_refresh += time.time() - t_ref
                log.debug(
                    f'[QS_DIAG] round={rounds} branch=G |G|={len(G)} '
                    f'confirmed={len(confirmed)} cands={len(cands)} need={need}'
                )
            else:





                confirmed.extend(G)
                confirmed.append(pivot)
                need -= len(G) + 1
                if need > 0:
                    le_below = [rest[i] for i, f in enumerate(flags) if not f]
                    t_ref = time.time()
                    if use_refresh_in_qs:
                        cands = self._refresh_partition(le_below)
                    else:
                        cands = list(le_below)
                        random.shuffle(cands)
                    cumul_refresh += time.time() - t_ref
                else:
                    cands = []
                log.debug(
                    f'[QS_DIAG] round={rounds} branch=LE |G|={len(G)} '
                    f'confirmed={len(confirmed)} cands={len(cands)} need={need}'
                )

        topk = confirmed
        if len(topk) != k:
            raise RuntimeError(
                f'[QS] Terminated with {len(topk)}/{k} entries '
                f'(confirmed={len(confirmed)}, cands={len(cands)})'
            )

        t_total = time.time() - t_total_start

        self._sort_total_s = t_total
        log.debug(
            f'[QS] Done: rounds={rounds} compares={total_compares} '
            f'confirmed={len(confirmed)} cands={len(cands)}'
        )
        log.info(
            f'[SORT_PERF] sort_total={t_total:.3f}s  '
            f'build_ratio={cumul_build:.3f}s ({100*cumul_build/max(t_total,0.001):.1f}%)  '
            f'mmb_local={cumul_mmb:.3f}s ({100*cumul_mmb/max(t_total,0.001):.1f}%)  '
            f'comm_roundtrip={cumul_comm:.3f}s ({100*cumul_comm/max(t_total,0.001):.1f}%)  '
            f'refresh={cumul_refresh:.3f}s ({100*cumul_refresh/max(t_total,0.001):.1f}%)  '
            f'rounds={rounds}'
        )

        if debug_oracle and has_plain_values and oracle_topk_ids is not None:
            got_ids = set(id(e) for e in topk[-k:])
            mismatches = len(oracle_topk_ids - got_ids)
            log.info(f'[QS_DIAG] secure top-k vs oracle mismatches={mismatches}')

        return topk

    def _precompute_zero_inverses(self, data, use_ec, p):

        if use_ec:
            return
        entries_needing_inv = [e for e in data if getattr(e, "_ZeroEncodingInv", None) is None]
        if not entries_needing_inv:
            return
        from concurrent.futures import ThreadPoolExecutor
        def _compute_inv(entry):
            inv_list = []
            for (c1, c2) in entry.ZeroEncoding:
                inv_c1 = gmpy2.invert(c1, p)
                inv_c2 = gmpy2.invert(c2, p)
                inv_list.append((inv_c1, inv_c2))
            entry._ZeroEncodingInv = inv_list
        with ThreadPoolExecutor() as executor:
            list(executor.map(_compute_inv, entries_needing_inv))

    def _build_pivot_batch(self, pivot, rest, use_ec, p):







        _mul = gmpy2.mul
        _fmod = gmpy2.f_mod

        mmb_pairs = [None] * len(rest)

        if use_ec:
            pivot_zero = pivot.ZeroEncoding
            enc_len = len(pivot_zero)
            for pidx, r in enumerate(rest):
                r_one = r.OneEncoding
                diff_encoding = [None] * enc_len
                for t in range(enc_len):
                    R_one, S_one = r_one[t]
                    R_zero, S_zero = pivot_zero[t]
                    diff_encoding[t] = [R_one - R_zero, S_one - S_zero]
                random.shuffle(diff_encoding)
                mmb_pairs[pidx] = [diff_encoding, []]
        else:
            if getattr(pivot, '_ZeroEncodingInv', None) is None:
                inv_list = []
                for (c1, c2) in pivot.ZeroEncoding:
                    inv_list.append((gmpy2.invert(c1, p), gmpy2.invert(c2, p)))
                pivot._ZeroEncodingInv = inv_list
            pivot_inv = pivot._ZeroEncodingInv
            enc_len = len(pivot_inv)
            for pidx, r in enumerate(rest):
                r_one = r.OneEncoding
                ratio_encoding = [None] * enc_len
                for t in range(enc_len):
                    c1, c2 = r_one[t]
                    inv_c1, inv_c2 = pivot_inv[t]
                    ratio_encoding[t] = [_fmod(_mul(c1, inv_c1), p),
                                         _fmod(_mul(c2, inv_c2), p)]
                random.shuffle(ratio_encoding)
                mmb_pairs[pidx] = [ratio_encoding, []]
        return mmb_pairs

    def _mmb_roundtrip(self, mmb_pairs, use_ec, p):






        if not mmb_pairs:
            return [], 0.0

        sub_batch_sz = int(os.environ.get('FEDTOPK_MMB_SUB_BATCH', '0'))
        if sub_batch_sz <= 0 or sub_batch_sz >= len(mmb_pairs):
            sub_batches = [mmb_pairs]
        else:
            sub_batches = [mmb_pairs[i:i + sub_batch_sz]
                           for i in range(0, len(mmb_pairs), sub_batch_sz)]
        n_sub = len(sub_batches)

        has_mixnet = hasattr(self, 'Mixnet') and hasattr(self, 'ElGamalInfo')
        for sb in sub_batches:
            if has_mixnet:
                sb_out = self.Mixnet.MultiplicativeMixnetBatch(self, sb)
            else:
                sb_out = sb
            if use_ec:
                self.SendData(self.roleNumber, self.roleNumber, 'MMB',
                              encode_ec_mmb_batch(sb_out), True, 1)
            else:
                self.SendData(self.roleNumber, self.roleNumber, 'MMB',
                              encode_mmb_batch(sb_out, p), True, 1)

        t_comm_start = time.time()
        self._mmb_pending_flags = []
        self.connection_count, self.exp_connects = 0, n_sub
        self.RcvData()
        t_comm = time.time() - t_comm_start

        flags = self._mmb_pending_flags
        self._mmb_pending_flags = None
        if not isinstance(flags, list) or any(not isinstance(f, bool) for f in flags):
            raise RuntimeError(
                f'[QS] Invalid MMB flags: type={type(flags).__name__}'
            )
        return flags, t_comm

    def _ensure_refresh_mask_pool(self, initial_size=None, num_threads=None, block=True):


















        if os.environ.get("FEDTOPK_ENABLE_MASK_POOL", "0") != "1":
            return None
        if getattr(self, 'refresh_mask_pool', None) is not None:
            pool = self.refresh_mask_pool
            if (
                block
                and getattr(pool, 'remaining', 0) <= 0
                and not getattr(pool, 'is_refilling', False)
                and hasattr(pool, 'precompute')
            ):
                t0 = time.time()
                pool.precompute(initial_size)
                self._record_offline_time(time.time() - t0)
            return pool
        if getattr(self, 'ElGamalInfo', None) is None or getattr(self.ElGamalInfo, 'p', None) is None:
            return None

        if getattr(self.ElGamalInfo, 'k', None) is None or getattr(self.ElGamalInfo, 'g', None) is None:
            return None
        if not hasattr(self, 'ElGamalPubKeys') or not hasattr(self, 'numberWorkers'):
            return None

        if num_threads is None:
            import multiprocessing as _mp
            num_threads = _mp.cpu_count()

        if initial_size is None:
            initial_size = int(os.environ.get("FEDTOPK_MASK_POOL_SIZE", "30000"))

        if isinstance(self.ElGamalInfo, ECElGamal):
            try:
                from security.ec_elgamal import ECMaskPool
            except Exception as exc:
                log.warning(f'[MaskPool] EC import failed at proc {self.roleNumber}: {exc}')
                return None

            try:
                k_all = self.ElGamalInfo.k.copy()
                for w in range(self.numberWorkers - 1):
                    k_all = k_all + self.ElGamalPubKeys[w].k
            except (IndexError, AttributeError, TypeError):
                return None

            pool = ECMaskPool(
                k_all,
                self.ElGamalInfo.p,
                num_threads=num_threads,
                worker_id=self.roleNumber,
            )
            self.refresh_mask_pool = pool

            log.info(
                f'[MaskPool] EC warm-up at proc {self.roleNumber}: size={initial_size}, '
                f'threads={num_threads}, block={block}'
            )
            t0 = time.time()
            if block:
                pool.precompute(initial_size)
                self._record_offline_time(time.time() - t0)
                log.info(
                    f'[MaskPool] EC warm-up complete at proc {self.roleNumber}: '
                    f'{initial_size} masks in {time.time()-t0:.2f}s'
                )
            else:
                pool.refill_async(initial_size)
                log.info(f'[MaskPool] EC async warm-up kicked off at proc {self.roleNumber}')
            return pool

        try:
            from fastmixnet import is_mask_pool_available
            from fastmixnet.mask_pool import MaskPool
        except Exception as exc:
            log.warning(f'[MaskPool] import failed at proc {self.roleNumber}: {exc}')
            return None
        if not is_mask_pool_available():
            return None


        try:
            k_all = self.ElGamalInfo.k
            for w in range(self.numberWorkers - 1):
                pk = self.ElGamalPubKeys[w]
                pk_k = pk.k if hasattr(pk, 'k') else pk[1]
                k_all = gmpy2.f_mod(k_all * pk_k, self.ElGamalInfo.p)
        except (IndexError, AttributeError, TypeError):
            return None

        pool = __import__('fastmixnet').mask_pool.MaskPool(
            p=self.ElGamalInfo.p, g=self.ElGamalInfo.g, k_all=k_all,
            num_threads=num_threads, worker_id=self.roleNumber,
        )
        self.refresh_mask_pool = pool

        log.info(
            f'[MaskPool] warm-up at proc {self.roleNumber}: size={initial_size}, '
            f'threads={num_threads}, block={block}'
        )
        t0 = time.time()
        if block:
            pool.precompute(initial_size)
            self._record_offline_time(time.time() - t0)
            log.info(
                f'[MaskPool] warm-up complete at proc {self.roleNumber}: '
                f'{initial_size} masks in {time.time()-t0:.2f}s'
            )
        else:
            pool.refill_async(initial_size)
            log.info(f'[MaskPool] async warm-up kicked off at proc {self.roleNumber}')
        return pool

    def _refresh_partition(self, entries):








        if len(entries) <= 1:
            return list(entries)

        use_ec = isinstance(self.ElGamalInfo, ECElGamal)
        refreshed = self.Mixnet.RefreshMixnetBatch(self, entries)

        if self.roleNumber == (self.numberParticipants - 1):
            return refreshed

        self._rf_pending = None
        rf_out = refreshed
        if self.security_level == 'secure':
            if use_ec:
                rf_out = encode_ec_entry_batch(refreshed)
            else:
                rf_out = encode_entry_batch(refreshed, self.ElGamalInfo.p)
        self.SendDirect(self.roleNumber, self.roleNumber + 1, 'RF', rf_out, 1)
        self.connection_count, self.exp_connects = 0, 1
        self.RcvData()
        result = self._rf_pending
        self._rf_pending = None
        if result is None:
            raise RuntimeError('[QS] RefreshMixnet chain returned no data')
        return result


    def genDistRandNum(self):
        if not self.randNumInitFlag:
            if self.roleNumber == (self.numberParticipants - 1):
                self.PaillierSend        = paillier_send()
                self.PaillierSend.pkey   = self.PaillierInfo.get_pkey()
                self.u_half     = self.PaillierSend.pkey.u // 2 // self.numberWorkers
            else:
                self.u_half     = self.PaillierPubKeys[0].pkey.u // 2 // self.numberWorkers


            self.randNumInit        = gmpy2.mpz_random(rand, self.u_half) + self.u_half
            self.Gamma              += self.randNumInit


            if self.roleNumber == (self.numberParticipants - 1):
                r_p                 = Paillier.gen_r(self.PaillierHelper, self.PaillierSend.pkey)
                enc_ele_tmp_p       = Paillier.encrypt(self.PaillierHelper, self.randNumInit, pkey=self.PaillierSend.pkey, r=r_p)
            else:
                r_p                 = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
                enc_ele_tmp_p       = Paillier.encrypt(self.PaillierHelper, self.randNumInit, pkey=self.PaillierPubKeys[0].pkey, r=r_p)


            s_1             = gmpy2.mpz_random(rand, self.ElGamalInfo.p) + 1
            gr_s1, m_s1     = ElGamal.encrypt(self.ElGamalInfo, enc_ele_tmp_p, self.ElGamalInfo.k, s_1)


            for EGPubKey in self.ElGamalPubKeys:
                if EGPubKey[0] >= self.roleNumber:
                    _, m_s1     = ElGamal.encrypt(self.ElGamalInfo, m_s1, EGPubKey[1], s_1)


            self.randNumInitFlag    = True


            self.sum_val = [gr_s1, m_s1]























            for role_num in range(self.numberParties, self.numberParticipants):
                if role_num != self.roleNumber:

                    get_queue_fxn_tmp = self.q(role_num)





                    self.SendDirect(self.roleNumber, role_num, 'RG', self.randNumInit, num_senders=1)
                    self.calc_data_size([self.roleNumber, 'RG', self.randNumInit])



            num_rg_expected = sum(1 for r in range(self.numberParties, self.numberParticipants) if r != self.roleNumber)
            for rcv_count in range(num_rg_expected):

                self.connection_count = rcv_count
                self.exp_connects = rcv_count + 1
                self.RcvData()



            if self.roleNumber == (self.numberParticipants - 1):
                log.debug('[SCORE_MASK_DIAG] Gamma-derived magnitude redacted at proc: ' + str(self.roleNumber))
            else:
                log.debug('Gamma = ' + str(self.Gamma))









        else:


            self.randNum_tmp = gmpy2.mpz_random(rand, self.randNumInit - 1) + 1


            send_CRS_unEnc = self.randNumInit - self.randNum_tmp



            if self.roleNumber == (self.numberParticipants - 1):
                r_p                 = Paillier.gen_r(self.PaillierHelper, self.PaillierSend.pkey)
                enc_ele_tmp_p       = Paillier.encrypt(self.PaillierHelper, self.randNum_tmp, pkey=self.PaillierSend.pkey, r=r_p)
            else:
                r_p                 = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
                enc_ele_tmp_p       = Paillier.encrypt(self.PaillierHelper, self.randNum_tmp, pkey=self.PaillierPubKeys[0].pkey, r=r_p)


            s_1             = gmpy2.mpz_random(rand, self.ElGamalInfo.p) + 1
            gr_s1, m_s1     = ElGamal.encrypt(self.ElGamalInfo, enc_ele_tmp_p, self.ElGamalInfo.k, s_1)


            for EGPubKey in self.ElGamalPubKeys:
                if EGPubKey[0] > self.roleNumber:
                    _, m_s1     = ElGamal.encrypt(self.ElGamalInfo, m_s1, EGPubKey[1], s_1)


            sum_val_tmp = [1, 1]
            sum_val_tmp[0], sum_val_tmp[1]      = self.sum_val[0] * gr_s1, self.sum_val[1] * m_s1
            self.sum_val[0], self.sum_val[1]    = gmpy2.f_mod(sum_val_tmp[0], self.ElGamalInfo.p), gmpy2.f_mod(sum_val_tmp[1], self.ElGamalInfo.p)


            self.sum_val_noEnc  += self.randNum_tmp



            if self.roleNumber == (self.numberParticipants - 1):

                r_p2                 = Paillier.gen_r(self.PaillierHelper, self.PaillierSend.pkey)
                enc_ele_tmp_p2       = Paillier.encrypt(self.PaillierHelper, send_CRS_unEnc, pkey=self.PaillierSend.pkey, r=r_p2)
            else:

                r_p2                 = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
                enc_ele_tmp_p2       = Paillier.encrypt(self.PaillierHelper, send_CRS_unEnc, pkey=self.PaillierPubKeys[0].pkey, r=r_p2)


            s_2             = gmpy2.mpz_random(rand, self.ElGamalInfo.p) + 1
            m_s2            = enc_ele_tmp_p2
            for EGPubKey in self.ElGamalPubKeys:
                if self.roleNumber == (self.numberParticipants - 1):

                    gr_s2, m_s2         = ElGamal.encrypt(self.ElGamalInfo, m_s2, EGPubKey[1], s_2)
                else:

                    if EGPubKey[0] > self.roleNumber:
                        gr_s2, m_s2     = ElGamal.encrypt(self.ElGamalInfo, m_s2, EGPubKey[1], s_2)


            if self.roleNumber == (self.numberParticipants - 1):
                gr_s2, m_s2     = ElGamal.encrypt(self.ElGamalInfo, m_s2, self.ElGamalInfo.k, s_2)


            self.sum_send_val = [gr_s2, m_s2, send_CRS_unEnc]



            num_senders = 1

            if self.roleNumber == (self.numberParticipants - 1):
                destination_role_number = self.get_round_leader()

                self.SendData(self.roleNumber, destination_role_number, 'RS', self.sum_send_val, False, num_senders)
            else:

                self.SendData(self.roleNumber, self.roleNumber + 1, 'RS', self.sum_send_val, False, num_senders)

    def ProcessLoop(self):

        if self.security_level == 'secure':
            t_keygen = time.time()
            self.ElGamalInfo.key_gen()
            log.debug(f'[PERF] ElGamal key_gen took {time.time() - t_keygen:.5f}s at proc: {self.roleNumber}')



        if self.transport_kind == "manager":
            self.connect_to_manager()
        t_setup_socket = time.time()
        self.SetupSocket()
        log.debug(f'[PERF] SetupSocket took {time.time() - t_setup_socket:.5f}s at proc: {self.roleNumber}')


        if self.security_level == 'secure':
            t_distkeys = time.time()
            self.DistributeKeys()
            log.debug(f'[PERF] DistributeKeys (outer call) took {time.time() - t_distkeys:.5f}s at proc: {self.roleNumber}')


        if self.transport_kind == "manager":
            try:

                self.manager.wait0().wait()
            except BrokenBarrierError:
                pass


        elapsed_time = round(time.time() - self.startTime, 5)
        log.debug(f'Elapsed time KEY/SETUP: {elapsed_time}')

        self._key_setup_elapsed = elapsed_time












        if self.security_level == 'secure' and self.verticalMode not in ('FullScan', 'VariantI3'):
            import multiprocessing as _mp
            _warm_threads = int(os.environ.get("FEDTOPK_MMB_THREADS", str(_mp.cpu_count())))
            _target_size = int(os.environ.get("FEDTOPK_MASK_POOL_SIZE", "30000"))
            pool = self._ensure_refresh_mask_pool(block=True, num_threads=_warm_threads)
            if pool is not None:

                _refill_t = getattr(pool, '_refill_thread', None)
                if _refill_t is not None and _refill_t.is_alive():
                    t0 = time.time()
                    _refill_t.join()
                    self._record_offline_time(time.time() - t0)

                if pool.remaining < _target_size:
                    t0 = time.time()
                    pool.ensure_available(_target_size, refill_chunk=_target_size)
                    self._record_offline_time(time.time() - t0)
                log.info(
                    f'[MaskPool] ready at proc {self.roleNumber}: '
                    f'remaining={pool.remaining}'
                )



        self.connection_count = 0
        self.exp_connects = 1
        self.RcvData(expected_msg_codes=('QW',))



        if self.security_level == 'secure' and self.ID_store is None and self.verticalMode not in ('FullScan', 'VariantI3'):
                self.ID_store = MixnetSortedList(self, self.k)



        if self.partitionScheme == 'horizontal':
            if self.security_level == 'secure':
                mmb_fast_enabled = os.environ.get("FEDTOPK_ENABLE_MMB_FAST", "0") == "1"
                refresh_fast_enabled = os.environ.get("FEDTOPK_ENABLE_REFRESH_FAST", "0") == "1"
                log.info(
                    '[CONFIG] Comparator: flag=True => lhs>rhs via '
                    'Lin–Tzeng ratio test (One(lhs)/Zero(rhs) == 1); sort swaps on True for ascending; '
                    f'mmb_fast={"on" if mmb_fast_enabled else "off"}, '
                    f'refresh_fast={"on" if refresh_fast_enabled else "off"}'
                )





            base_batch_size = self.k * self.numberParties

            batch_multiplier = int(os.environ.get("FEDTOPK_BATCH_MULTIPLIER", "1"))
            self.batchSize = base_batch_size * batch_multiplier
            log.debug(f'[PERF] batchSize set to {self.batchSize} (base={base_batch_size}, multiplier={batch_multiplier}) at proc: {self.roleNumber}')


            if hasattr(self, 'msg_store') and len(self.msg_store) >= self.batchSize:
                log.debug(f'[DIAG] batchSize set, checking msg_store: {len(self.msg_store)} entries (batchSize={self.batchSize}) at proc: {self.roleNumber}')





            if self.transport_kind == "manager":
                try:

                    self.manager.wait0().wait()

                except BrokenBarrierError:
                    pass

            if self.is_round_leader():
                self.connection_count, self.exp_connects = 0, self.numberParties + 1
                expected_online_msgs = ('ST', 'KV', 'KM')

            elif self.roleNumber == (self.numberParticipants - 1):
                self.connection_count, self.exp_connects = 0, 1
                expected_online_msgs = ('KV',)
            else:
                self.connection_count, self.exp_connects = 0, 1
                expected_online_msgs = ('KV',)
            self.RcvData(expected_msg_codes=expected_online_msgs)


            if self.is_round_leader():
                if self.security_level == 'secure':
                    self.topKreturn     = self.quickSelect(self.aggregateTopK[0])


                    query_return = []
                    for ind in range(0, self.k):
                        query_return.append(self.topKreturn[-(ind + 1)].ID)
                    mix_input       = self.DecryptionMixnet(query_return)
                    num_senders     = 1
                    self.SendData(self.roleNumber, 0, 'QR', mix_input, True, num_senders)
                elif self.security_level == 'nonsecure':


                    sorted_data = sorted(self.aggregateTopK[0], key=lambda x: x.value)
                    self.topKreturn = sorted_data


                    query_return = []
                    for ind in range(0, self.k):

                        query_return.append(self.topKreturn[-(ind + 1)].noEncID)


                    num_senders = 1
                    self.SendData(self.roleNumber, 0, 'QR', query_return, True, num_senders)
            else:
                self.RcvStatus = True
                while self.RcvStatus:
                    self.connection_count, self.exp_connects = 0, 1
                    self.RcvData()
        elif self.partitionScheme == 'vertical' and self.verticalMode == 'FullScan':
            from vertical_full_scan import run_worker
            self._precompute_warmup_elapsed = getattr(self, 'offline_time_total', 0.0)
            self.offline_time_total = 0.0
            run_worker(self)

        elif self.partitionScheme == 'vertical':

            if self.transport_kind == "manager":
                try:

                    self.manager.wait0().wait()

                except BrokenBarrierError:
                    pass


            elapsed_time = round(time.time() - self.startTime, 5)
            log.debug(f'Elapsed time QW: {elapsed_time}')






            self._precompute_warmup_elapsed = getattr(self, 'offline_time_total', 0.0)
            self.online_start_time = time.time()
            self.offline_time_total = 0.0
            if self.verticalMode == 'VariantI2' and self.is_round_leader():
                from vertical_ablation import I2_PROTOCOL
                for party in range(self.numberParties):
                    self.SendDirect(self.roleNumber, party, 'I2_START', I2_PROTOCOL,
                                    num_senders=1, round_id=0)

















            log.debug('Workers entered algo at proc: ' + str(self.roleNumber))
            self.batchSize = self.numberParties
            log.info(
                f'[CONFIG] Vertical beta_access={self.betaAccess}; '
                f'sg_per_party={self.betaSgPerParty}; '
                f'TA batch={self.batchSize}; mode={self.verticalMode}'
            )
            self._final_leader = False
            self._progress_rounds_completed = 0
            progress = ProtocolProgress(self, log)
            progress.start()
            while True:
                self.set_protocol_round(self.numRounds)
                if self.security_level == 'secure':
                    if int(self.betaAccess) == 1 and int(self.numRounds) == 0:
                        self.sgBatchSize = int(self.numberParties) * int(self.k)
                    else:
                        self.sgBatchSize = int(self.numberParties) * int(self.betaSgPerParty)
                else:
                    self.sgBatchSize = self.numberParties
                if self.is_round_leader(round_id=self.numRounds):
                    self.RcvStatus = True
                    self.checkTA = True
                    while self.RcvStatus and self.checkTA:
                        self.connection_count, self.exp_connects = 0, 1
                        self.RcvData()

                    self._progress_rounds_completed = self.numRounds + 1
                    if self.verticalMode == 'VariantI3':
                        from vertical_variant_i3 import finish_round
                        query_return = finish_round(self)
                    elif self.thresholdCheck and self.security_level == 'secure':
                        query_return = self.ID_store.get_top_k()
                    elif self.thresholdCheck and self.security_level == 'nonsecure':
                        query_return = sorted(self.ID_store, key=lambda entry: entry.value, reverse=True)[:self.k]
                    else:
                        query_return = []

                    if not self.round_coordinator.should_terminate(query_return):
                        self.round_coordinator.broadcast_continue()
                        self.checkTA = True
                        self.numRounds += 1
                        log.debug('Moderator begining next round...')
                        continue

                    query_return_IDs = []
                    for entry in query_return:
                        if self.verticalMode == 'VariantI3':
                            query_return_IDs.append(entry)
                            continue
                        if self.security_level == 'secure':
                            query_return_IDs.append(getattr(entry, 'noEncID', entry.ID))
                        elif self.security_level == 'nonsecure':
                            query_return_IDs.append(entry.noEncID)
                    self.round_coordinator.send_final(query_return_IDs, self.security_level)
                    log.info('[ABLATION] mode=%s rounds_completed=%s threshold_comparison=%s',
                             self.verticalMode, self.numRounds + 1,
                             'off' if self.verticalMode == 'NoPrune' else 'on')
                    self._final_leader = True
                    break



                target_round = int(self.numRounds)
                self.RcvStatus = True
                while self.RcvStatus:
                    self.connection_count, self.exp_connects = 0, 1
                    self.RcvData()
                    if self.get_protocol_round() > target_round:
                        self._progress_rounds_completed = target_round + 1
                        self.numRounds = self.get_protocol_round()
                        break
                if (not self.RcvStatus) and self.RcvCheck >= self.numberParties:
                    self._progress_rounds_completed = self.numRounds + 1
                    break
            progress.stop()


        if self.is_round_leader():
            t_end        = time.time()
            key_setup_s  = getattr(self, '_key_setup_elapsed', 0.0)

            precompute_s = getattr(self, '_precompute_warmup_elapsed', 0.0)

            residual_warmup_s = getattr(self, 'offline_time_total', 0.0)
            wall_total_s = t_end - self.startTime
            if hasattr(self, 'online_start_time'):
                online_elapsed = (t_end - self.online_start_time) - residual_warmup_s
            else:
                online_elapsed = wall_total_s - key_setup_s - precompute_s - residual_warmup_s
            total_warmup_s = precompute_s + residual_warmup_s







            if hasattr(self, 'protocol_start_time'):
                protocol_online_s = t_end - self.protocol_start_time
            else:
                protocol_online_s = online_elapsed

            log.info(
                f'[E2E] wall={wall_total_s:.3f}s  '
                f'key_setup={key_setup_s:.3f}s (offline)  '
                f'maskpool_warmup={total_warmup_s:.3f}s (offline)  '
                f'online={online_elapsed:.3f}s  '
                f'protocol_online={protocol_online_s:.3f}s'
            )
            if self.verticalMode in ('VariantI2', 'VariantI3'):
                log.info('[VARIANT_PROTOCOL] mode=%s online=%.3fs encrypted_sort=%.3fs',
                         self.verticalMode, protocol_online_s, getattr(self, '_sort_total_s', 0.0))
            else:
                log.info(
                    f'[PROTOCOL] Breakdown: '
                    f'kv_shuffle_chain≈{(protocol_online_s - getattr(self, "_sort_total_s", 0.0)):.3f}s  '
                    f'sort={getattr(self, "_sort_total_s", 0.0):.3f}s  '
                    f'total_protocol={protocol_online_s:.3f}s'
                )
            log.debug("--- %s seconds (online) ---" % round(online_elapsed, 5))
            log.info('Number of TA rounds required: ' + str(self.numRounds))
        else:
            log.info('Worker: ' + str(self.roleNumber) + ', finished process loop!')

        log.info('Proc ' + str(self.roleNumber) + ' sent ' + str(self.CommunicationMB) + ' total bytes of data')


        if hasattr(self, 'cleanup_ta_thread_pool'):
            self.cleanup_ta_thread_pool()

        if self.roleNumber == (self.numberParticipants - 1) and self.transport_kind == "manager":
            self.manager.set().set()


        self.cleanup()
        log.info('Proc ' + str(self.roleNumber) + ' has terminated')


def setupWorker(unitTest=False):

    start_time = time.time()
    start_time = time.time()



    dataset          = sys.argv[1]
    norm_type        = sys.argv[2]
    query_weights_in = sys.argv[3]
    k_in             = sys.argv[4]
    num_parties      = int(sys.argv[5])
    num_workers      = int(sys.argv[6])
    partition_scheme = sys.argv[7]
    security_level   = sys.argv[8]
    role_number      = int(sys.argv[9])
    address_list     = sys.argv[10]
    log.debug('Worker set using inputs...')
    seed_process("worker", role_number)
    global rand
    if deterministic_enabled():
        rand = gmp_random_state("worker", role_number)
        try:
            import mixnet_helper as _mixnet_helper
            _mixnet_helper.rand = gmp_random_state("mixnet", role_number)
        except Exception:
            pass
        try:
            import security.elgamal as _elgamal
            _elgamal.rand = gmp_random_state("elgamal", role_number)
        except Exception:
            pass
        try:
            import security.paillier as _paillier
            _paillier.rand = gmp_random_state("paillier", role_number)
        except Exception:
            pass






















    num_participants    = num_parties + num_workers
    role_numbers        = list(range(num_participants))
    if partition_scheme == "vertical":
        assert_protocol_invariants(num_parties, num_workers)


    from addressing import parse_address_list, debug_address_mapping

    address_roots = address_list.split(',')
    allAddresses, roles = parse_address_list(address_roots, num_parties, num_workers)


    import logging
    log.debug(debug_address_mapping(address_roots, allAddresses, roles, num_parties, num_workers))



    k               = int(k_in)



    e_key_len   = int(os.environ.get("FEDTOPK_EG_KEY_LEN", "256"))
    e_bit_len   = int(os.environ.get("FEDTOPK_EG_BIT_LEN", "3072"))

    if security_level == 'secure':
        t_elgamal_start = time.time()
        if partition_scheme == 'horizontal':
            eg_worker_info = ECElGamal()
            log.info('[CONFIG] Using EC-ElGamal P-256 for horizontal mode')
        else:
            eg_worker_info = ElGamal(e_key_len, e_bit_len)
            log.info(
                '[CONFIG] outer ElGamal target_security_bits=%s parameter_set=%s p_bits=%s q_bits=%s',
                eg_worker_info.security_bits, eg_worker_info.parameter_set,
                eg_worker_info.p.bit_length(), eg_worker_info.q.bit_length(),
            )
        log.debug(f'ElGamal construction took {time.time() - t_elgamal_start:.5f}s')

        if partition_scheme == 'vertical':
            eg_p = eg_worker_info.p
            if os.environ.get("FEDTOPK_VERTICAL_PAILLIER_BITS"):
                p_bit_len = required_paillier_bits()
                effective_mask_bits = None
            else:
                p_bit_len, effective_mask_bits = derive_paillier_bits_for_outer(
                    int(eg_p).bit_length(), num_workers
                )
            pa01 = Paillier(p_bit_len)

            last_error = None
            for count in range(11):
                pa01.key_gen()
                try:
                    budget = derive_budget(pa01.get_pkey(), eg_p, num_parties, num_workers)
                    log.info(
                        f"[SCORE_MASK_CONFIG] vertical Paillier bits={p_bit_len} "
                        f"n_bits={budget['paillier_n_bits']} "
                        f"cipher_bits={budget['paillier_cipher_bits']} "
                        f"score_diff_bits={budget['score_diff_bits']} "
                        f"aggregate_mask_entropy_bits={budget['aggregate_mask_entropy_bits']} "
                        f"requested_per_worker_mask_bits={budget['per_worker_mask_bits']} "
                        f"effective_per_worker_mask_bits={budget['effective_per_worker_mask_bits']} "
                        f"effective_aggregate_mask_bits={budget['effective_aggregate_mask_bits']} "
                        f"mask_product_upper_bits={budget['mask_product_upper_bits']}"
                    )
                    break
                except RuntimeError as exc:
                    last_error = exc
                    log.debug('key gen count: ' + str(count))
            else:
                raise last_error






    transport_kind = os.environ.get("FEDTOPK_TRANSPORT")
    if not transport_kind:
        if partition_scheme == "vertical":
            transport_kind = os.environ.get("FEDTOPK_VERTICAL_TRANSPORT", "grpc")
        else:
            transport_kind = "grpc"
    CE = CommunicationEnvironment(allAddresses, num_parties, num_workers, roles, transport_kind=transport_kind)


    if dataset == 'raisin':
        file_path = './raisin_preprocess_norm_l1.csv'
    elif dataset == 'housing':
        file_path = './housing_preprocess_norm_l1.csv'
    elif dataset == 'dry_bean':
        file_path = './drybean_preprocess_norm_l1.csv'
    elif dataset == 'wine_quality':
        file_path = './winequality_preprocess_norm_l1.csv'
    elif dataset == 'shuttle':
        file_path = './shuttle_preprocess_norm_l1.csv'























    if role_number == (num_participants - 1):
        if partition_scheme == 'horizontal':
            if security_level == 'secure':
                worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, eg_worker_info, startTime = start_time)
            else:
                worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, None, startTime = start_time)
        elif partition_scheme == 'vertical':

            if security_level == 'secure':
                worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, eg_worker_info, pa01, startTime = start_time)
            elif security_level == 'nonsecure':
                worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, startTime = start_time)
    else:
        if security_level == 'secure':
            worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, eg_worker_info, startTime = start_time)
        elif security_level == 'nonsecure':
            worker_role = Worker(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, None, startTime = start_time)


    if not unitTest:







        worker_role.ProcessLoop()
    else:
        return worker_role

if __name__ == '__main__':

    log = logging.getLogger('fedtopk')
    level_name = os.environ.get('FEDTOPK_LOG_LEVEL', 'INFO').upper()
    log_level = getattr(logging, level_name, logging.INFO)
    log.setLevel(log_level)
    t = datetime.datetime.now()
    os.makedirs('runtime/logging', exist_ok=True)
    time_format = "%Y%m%d%T%H%M%S"

    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s', datefmt=time_format)
    fh = logging.FileHandler(filename=f'runtime/logging/role_{sys.argv[8]}_{t.strftime("TY%d%m%T%H%M%S")}.log')
    fh.setFormatter(formatter)
    fh.setLevel(log_level)
    log.addHandler(fh)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    console.setLevel(log_level)
    log.addHandler(console)

    log.info('[RUNTIME] worker source=%s send_threads_env=%s', os.path.abspath(__file__), os.environ.get('FEDTOPK_SEND_THREADS'))

    setupWorker()
