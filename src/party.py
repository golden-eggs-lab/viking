import numpy as np
import pandas as pd
import sys
import time
import random
import secrets
from communication_helper import CommunicationEnvironment
from vertical_ablation import configured_mode, configure_query, configured_full_scan_selection, I2_PROTOCOL
from threading import BrokenBarrierError, Lock
import pickle
import gmpy2
import multiprocessing as mp
import logging
import datetime
import os
import pickle
import socket
import traceback
import gc
from concurrent.futures import ThreadPoolExecutor, as_completed


from security.elgamal import ElGamal
from security.paillier import Paillier
from security.ec_elgamal import ECElGamal, ECPoint, ECEKey, decode_point, encrypt_bulk_nolock
from bit_compare import Encoding, COMPARATOR_BIT_LEN, ID_BIT_LEN, derive_bit_length
from debug_flags import ASSERT_EXPECTED
from time import sleep
from sealpir import SealPIR, PirParams
from vertical_compare_security import derive_budget, assert_protocol_invariants
from seed_control import deterministic_enabled, deterministic_randbelow, gmp_random_state, seed_process
import seal
import sealp
from manager import get_ServerManager
from messages import paillier_send, elgamal_send, EntryStorage
from mmb_codec import encode_entry_batch, encode_ec_entry_batch

picklingFlag = False


def binary_to_uint8(party_obj, bytestring, db_enc):


    component_len = party_obj.pir_component_bytes
    payload = bytestring[2:]
    max_payload = component_len - 2
    if max_payload <= 0:
        raise ValueError(f"PIR component length {component_len} is too small")
    if len(payload) > max_payload:
        raise ValueError(
            f"Encoded component payload is {len(payload)} bytes, exceeds configured "
            f"payload length {max_payload}. Increase FEDTOPK_PIR_COMPONENT_BYTES."
        )

    chunk = bytearray(component_len)
    chunk[0:2] = int(len(payload)).to_bytes(2, "big")
    chunk[2:2 + len(payload)] = payload
    db_enc.extend(chunk)

    return db_enc


class objOT():
    def __init__(self):
        self.pubKey         = None
        self.partyOfOrigin  = None

class objSS_OT():
    def __init__(self):
        self.query          = None
        self.partyOfOrigin  = None
        self.newIdFlag      = None
        self.select_inds    = None

class objSR_OT():
    def __init__(self):
        self.reply          = None
        self.partyOfOrigin  = None

class Party(CommunicationEnvironment):
    def __init__(self, role_number, role, partition_scheme, security_level, CommEnv, norm_type, query_weights=None, k_param=None, startTime=None, expected_answer=None, beta_access=None):
        super().__init__(
            CommEnv.addresses,
            CommEnv.numberParties,
            CommEnv.numberWorkers,
            CommEnv.roles,
            transport_kind=getattr(CommEnv, "transport_kind", "manager"),
        )
        self.socket             = None
        self.moderatorInd       = 1
        self.roleNumber         = role_number
        self.role               = role
        self.partitionScheme    = partition_scheme
        self.verticalMode       = configured_mode(partition_scheme)
        self.expected_answer    = expected_answer
        self.security_level     = security_level
        self.norm_type          = norm_type
        self.queryWeights       = query_weights
        self.k                  = k_param
        self.data               = None
        self.aggregateTopK      = []
        self.scores             = None
        self.scoresOT           = None
        self.topKreturn         = None
        self.readColInds        = None
        self.terminateTA        = False
        self.sumID              = None
        self.currentIDsum       = [1,1]
        self.currentIDsumInvert = [1,1]
        self.countSR            = 0
        self.checkTA            = True
        self.storeSR            = []
        self.randNumInit_flag   = False
        self.negotiatedScoreBitLen = None
        self.negotiatedIdBitLen = None
        self._bitwidth_reports  = []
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
        self.betaDummyScore     = min(-1, int(os.environ.get("FEDTOPK_BETA_DUMMY_SCORE", "-1")))
        self.betaDummySpan      = max(1, int(os.environ.get("FEDTOPK_BETA_DUMMY_SPAN", "1000000")))
        self._betaDummyScoresUsed = set()
        self.betaDiag           = os.environ.get("FEDTOPK_BETA_DIAG", "0") == "1"
        if self.betaAccess > 1 or self.betaDiag:
            log.debug(
                f'[BETA_CONFIG] Party {self.roleNumber} beta_access={self.betaAccess} '
                f'sg_per_party={self.betaSgPerParty} '
                f'dummy_score_max={self.betaDummyScore} dummy_span={self.betaDummySpan}'
            )


        self.connection_count   = 0
        self.exp_connects       = None
        self.RcvStatus          = False
        self.RcvCheck           = 0
        self.Encoding           = Encoding()
        self.CommunicationMB    = 0
        self.startTime          = startTime
        self.newIdFlag          = False
        self.manager            = None
        self.queue              = None
        self.barrier2           = None
        self.pubKeysPIRdict     = {}
        self.enc_params         = None
        self.pir_params         = None
        self.pir_client         = None
        self.pir_server         = None
        self.pir_queries        = []
        self.pir_send_replies   = []
        self.pir_offset         = None
        self.db_len             = 0
        self.e_bit_len          = 0
        self.pir_component_bytes = 0
        self.galois_keys        = None
        self.galois_keys_bytes  = None
        self.db_enc             = []
        self.db_enc_pair        = []



        self.ElGamalInfo        = None
        self.ElGamalPubKeys     = []
        self.PaillierInfo       = None
        self.PaillierPubKeys    = []

        self.PaillierHelper     = Paillier(1)


        if self.roleNumber == (self.numberParties - 1):
            self.num_process    = 2
        else:
            self.num_process    = 1



        self.sendData           = None
        self.sortedAccessInd    = 0


        self._queue_factories   = {}

        self._queue_proxies     = {}

        io_workers = min(8, os.cpu_count())
        self.io_executor = ThreadPoolExecutor(max_workers=io_workers)

    def q(self, index):






        if getattr(self, 'queues', None) is None:
            if self.transport_kind == "manager":
                log.debug(f"queues is None in q({index}); attempting lazy connect to manager")
                try:

                    self.connect_to_manager()
                except Exception as e:
                    tb = traceback.format_exc()
                    log.debug('Lazy connect_to_manager failed:')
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
            log.debug(f"Failed to return queue factory for index {index}: {e}")
            raise

    def qp(self, index):

        if index in self._queue_proxies:
            return self._queue_proxies[index]
        queue_factory = self.q(index)
        proxy = queue_factory()
        self._queue_proxies[index] = proxy
        return proxy

    def _send_party_peer(self, dest_role, msg_code, payload):
        self.SendDirect(self.roleNumber, int(dest_role), msg_code, payload, num_senders=1)
        self.calc_data_size((self.roleNumber, msg_code, payload))

    def _collect_party_messages(self, msg_code, expected_count, round_id):
        collected = []
        buffered = []
        inbox_timeout_env = os.environ.get("FEDTOPK_PARTY_INBOX_TIMEOUT_S", "0")
        try:
            inbox_timeout_s = float(inbox_timeout_env)
        except Exception:
            inbox_timeout_s = 0.0
        if inbox_timeout_s <= 0:
            inbox_timeout_s = None
        while len(collected) < expected_count:
            if self.transport_kind == "grpc":
                env = self._inbox.get(msg_codes=(msg_code,), timeout_s=inbox_timeout_s)
                payload = env.payload
                payload_round = payload[-1] if isinstance(payload, (list, tuple)) and len(payload) > 0 else None
                if payload_round is None or payload_round == round_id:
                    collected.append(payload)
                else:
                    buffered.append(env)
            else:
                queue_proxy = self.qp(self.roleNumber)
                msg_rcv = queue_proxy.get()
                if len(msg_rcv) < 3:
                    log.debug(f"Malformed {msg_code} message at proc {self.roleNumber}: {msg_rcv}")
                    continue
                if msg_rcv[1] != msg_code:
                    queue_proxy.put(msg_rcv)
                    continue
                payload = msg_rcv[2]
                payload_round = payload[-1] if len(payload) > 0 else None
                if payload_round is None or payload_round == round_id:
                    collected.append(payload)
                else:
                    buffered.append(msg_rcv)

        if buffered:
            if self.transport_kind == "grpc":
                for env in buffered:
                    self._inbox.put(env)
            else:
                queue_proxy = self.qp(self.roleNumber)
                for msg in buffered:
                    self.io_executor.submit(queue_proxy.put, msg)
        return collected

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
                    log.debug('Manager socket probe: ' + msg)
                except Exception as e:
                    log.debug('Manager socket probe exception: ' + str(e))

                self.manager.connect()
                try:
                    self.queues = self.manager.get_queues()
                    log.debug('Successfully retrieved queues proxy from manager')
                except Exception as e:
                    log.debug('Failed to retrieve get_queues from manager: ' + str(e))
                log.debug('Connected to manager, proc: ' + str(self.roleNumber))
                break
            except Exception as e:
                tb = traceback.format_exc()
                log.debug('Manager connection error:')
                log.debug(tb)
                log.debug('Could not connect to manager at ' + str(self.addresses[-1]) + ' - retrying in 2s')
                time.sleep(2)
                count += 1
                if count > 30:
                    log.debug('Giving up after 30 retries connecting to manager')
                    raise


    def set_pir_params(self, db_len, e_bit_len):
        self.db_len     = db_len
        self.e_bit_len  = e_bit_len
        if self.partitionScheme == 'vertical':
            self.e_bit_len = int(os.environ.get("FEDTOPK_EG_BIT_LEN", "3072"))
            e_bit_len = self.e_bit_len
        default_component_bytes = (int(e_bit_len) + 7) // 8 + int(os.environ.get("FEDTOPK_PIR_COMPONENT_SLACK_BYTES", "16"))
        self.pir_component_bytes = int(os.environ.get("FEDTOPK_PIR_COMPONENT_BYTES", "0") or 0)
        if self.pir_component_bytes <= 0:
            self.pir_component_bytes = default_component_bytes
        min_component_bytes = (int(e_bit_len) + 7) // 8
        if self.pir_component_bytes < min_component_bytes:
            raise ValueError(f"FEDTOPK_PIR_COMPONENT_BYTES={self.pir_component_bytes} is smaller than raw ElGamal width {min_component_bytes}")
        log.info(f"[CONFIG] Party {self.roleNumber}: PIR component_bytes={self.pir_component_bytes} item_bytes={self.pir_component_bytes * 4}")

    def pir_init(self):
        if self.PaillierPubKeys:
            budget = derive_budget(
                self.PaillierPubKeys[0].pkey,
                self.ElGamalInfo.p,
                self.numberParties,
                self.numberWorkers,
            )
            log.info(
                f"[SCORE_MASK_CONFIG] Party {self.roleNumber} "
                f"paillier_n_bits={budget['paillier_n_bits']} "
                f"paillier_cipher_bits={budget['paillier_cipher_bits']} "
                f"score_diff_bits={budget['score_diff_bits']} "
                f"aggregate_mask_entropy_bits={budget['aggregate_mask_entropy_bits']} "
                f"requested_per_worker_mask_bits={budget['per_worker_mask_bits']} "
                f"effective_per_worker_mask_bits={budget['effective_per_worker_mask_bits']} "
                f"effective_aggregate_mask_bits={budget['effective_aggregate_mask_bits']} "
                f"mask_product_upper_bits={budget['mask_product_upper_bits']}"
            )



        self.enc_params, self.pir_params = SealPIR.gen_pir_params(self.db_len, self.pir_component_bytes * 16)






        self.pir_client = sealp.PIRClient(self.enc_params, self.pir_params)
        self.pir_server = sealp.PIRServer(self.enc_params, self.pir_params)
        self.galois_keys = self.pir_client.generate_galois_keys()








        gk_file_name = './src/tmp_galois_keys/gk' + str(self.roleNumber) + '.bin'
        os.makedirs(os.path.dirname(gk_file_name), exist_ok=True)
        self.galois_keys.save(gk_file_name)


        with open(gk_file_name, mode='rb') as file:
            self.galois_keys_bytes = file.read()

    def cleanup_pir_native(self):
        for attr in (
            'pir_server', 'pir_client', 'galois_keys', 'pir_params',
            'enc_params', 'galois_keys_bytes'
        ):
            try:
                setattr(self, attr, None)
            except Exception as exc:
                log.debug(f'[PIR_CLEANUP] failed to clear {attr} at proc {self.roleNumber}: {exc}')
        gc.collect()

    def pir_encrypt_database(self, database_input=None):

        db_enc      = []
        db_enc_pair = []

        try:
            if database_input == None:
                database    = self.scoresOT.astype('int')
            else:
                database    = database_input
        except:
            database        = database_input

        for value in database:
            enc_ele_tmp     = gmpy2.mpz(value)


            r_p             = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
            enc_ele_tmp_p   = Paillier.encrypt(self.PaillierHelper, enc_ele_tmp, pkey=self.PaillierPubKeys[0].pkey, r=r_p)
            enc_ele_tmp_p_inv = gmpy2.invert(enc_ele_tmp_p, gmpy2.mpz(self.PaillierPubKeys[0].pkey.usquare))

            r_party             = ElGamal.gen_r(self.ElGamalInfo)
            enc_ele = enc_ele_tmp_p

            r_party_inv = ElGamal.gen_r(self.ElGamalInfo)
            enc_ele_inv = enc_ele_tmp_p_inv

            for w in range(self.numberWorkers):
                ene_ele_r, enc_ele    = ElGamal.encrypt(self.ElGamalInfo, enc_ele, self.ElGamalPubKeys[w][1], r_party)
                ene_ele_r_inv, enc_ele_inv    = ElGamal.encrypt(self.ElGamalInfo, enc_ele_inv, self.ElGamalPubKeys[w][1], r_party_inv)
            enc_val_out         = [ene_ele_r, enc_ele, ene_ele_r_inv, enc_ele_inv]
            db_enc_pair.append(enc_val_out)


            for comp in enc_val_out:
                bin_tmp = gmpy2.to_binary(comp)
                db_enc = binary_to_uint8(self, bin_tmp, db_enc)
        self.db_enc = db_enc

        try:
            if database_input == None:
                return db_enc_pair
        except:
            return self.db_enc


    def pir_to_encrypted_pair(self, elems):

        byte_tmp    = bytearray(elems)
        b_tmp       = bytearray(b'\x01\x01')

        chunk_size  = self.pir_component_bytes

        chunks = [byte_tmp[i*chunk_size:(i+1)*chunk_size] for i in range(4)]

        outs = []
        for chunk in chunks:
            if len(chunk) < 2:
                raise ValueError("PIR component chunk is too short for length prefix")
            payload_len = int.from_bytes(bytes(chunk[:2]), "big")
            if payload_len > len(chunk) - 2:
                raise ValueError(
                    f"PIR component payload length {payload_len} exceeds chunk capacity {len(chunk) - 2}"
                )
            payload = bytes(chunk[2:2 + payload_len])
            outs.append(gmpy2.from_binary(bytes(b_tmp) + payload))

        c = [outs[0], outs[1]]
        c_inv = [outs[2], outs[3]]
        return c, c_inv

    def ReadDataHorizontal(self, file_location, row_numbers):
        cols            = list(pd.read_csv(file_location, nrows = 1))
        start_ind       = row_numbers[0] + 1
        row_count       = len(row_numbers)
        row_ID          = row_numbers


        keep_cols       = cols
        log.debug(f'ReadDataHorizontal at proc {self.roleNumber}: cols={cols}, num_cols={len(keep_cols)}')
        data_series_tmp = pd.read_csv(file_location, skiprows = range(1,start_ind), nrows = row_count, usecols = keep_cols)
        log.debug(f'ReadDataHorizontal at proc {self.roleNumber}: data shape={data_series_tmp.shape}, columns={list(data_series_tmp.columns)}')
        data_series_tmp = data_series_tmp.set_axis(row_ID)
        self.data       = data_series_tmp

    def ReadDataVertical(self, file_location):
        cols            = list(pd.read_csv(file_location, nrows = 1))
        cols_use        = cols
        num_cols        = len(cols_use)



        if self.roleNumber == 0:
            col_ind             = int(num_cols * ((self.roleNumber + 1) / self.numberParties))
            read_cols           = cols_use[:col_ind]
            self.readColInds    = [0, col_ind]

        elif self.roleNumber > 0 and self.roleNumber < (self.numberParties - 1):
            col_ind_start       = int(num_cols * ((self.roleNumber) / self.numberParties))
            col_ind_end         = int(num_cols * ((self.roleNumber + 1) / self.numberParties))
            read_cols           = cols_use[col_ind_start:col_ind_end]
            self.readColInds    = [col_ind_start, col_ind_end]

        else:
            col_ind_start       = int(num_cols * ((self.roleNumber) / self.numberParties))
            read_cols           = cols_use[col_ind_start:]
            self.readColInds    = [col_ind_start, num_cols]


        data_series_tmp = pd.read_csv(file_location, usecols = [i for i in read_cols], sep = ',')
        self.data       = data_series_tmp


    def CalculateScores(self):
        if self.partitionScheme == 'horizontal':



            print('Data at proc: ' + str(self.roleNumber) + ' = ' + str(self.data.head()))
            print('Query weights at proc: ' + str(self.roleNumber) + ' = ' + str(self.queryWeights))

            if isinstance(self.queryWeights, np.ndarray):

                if len(self.queryWeights) != len(self.data.columns):
                    raise ValueError(f"queryWeights length ({len(self.queryWeights)}) does not match data columns ({len(self.data.columns)}). Data columns: {list(self.data.columns)}")

                qw_series = pd.Series(self.queryWeights, index=self.data.columns)
            else:
                qw_series = pd.Series(self.queryWeights)

                if len(qw_series) != len(self.data.columns):
                    raise ValueError(f"queryWeights length ({len(qw_series)}) does not match data columns ({len(self.data.columns)}). Data columns: {list(self.data.columns)}")
                qw_series.index = self.data.columns
            scores_tmp  = self.data * qw_series
            self.scores = scores_tmp.sum(axis=1).sort_values(ascending=False)
        elif self.partitionScheme == 'vertical':

            qw_proc = self.queryWeights[self.readColInds[0]:self.readColInds[1]]


            scores_tmp = self.data * qw_proc
            self.scoresOT = scores_tmp.sum(axis=1).astype(int)
            self.scoresOT.index += 1
            self.scores = (self.scoresOT if self.verticalMode == "FullScan"
                           else self.scoresOT.sort_values(ascending=False))





    def _local_bitwidth_needs(self):

        if self.scores is None or len(self.scores) == 0:
            return 2, 2
        max_score = max(abs(int(v)) for v in self.scores.tolist())
        max_id = max(int(i) for i in self.scores.index.tolist())
        return derive_bit_length(max_score), derive_bit_length(max_id)

    def _negotiate_bitwidths(self):

        local_score_bits, local_id_bits = self._local_bitwidth_needs()
        query_originator = self.roles.index('query_originator')

        if self.role == 'query_originator':
            reports = [(local_score_bits, local_id_bits)]
            self._bitwidth_reports = []
            expected = self.numberParties - 1
            if expected > 0:
                self.connection_count = 0
                self.exp_connects = expected
                self.RcvData()
                reports.extend(self._bitwidth_reports)
            self.negotiatedScoreBitLen = max(r[0] for r in reports)
            self.negotiatedIdBitLen = max(r[1] for r in reports)
            for i in range(self.numberParties):
                if i != self.roleNumber:
                    self.SendDirect(
                        self.roleNumber, i, 'BW',
                        [self.negotiatedScoreBitLen, self.negotiatedIdBitLen],
                        num_senders=1
                    )
        else:
            self.SendDirect(
                self.roleNumber, query_originator, 'BW',
                [local_score_bits, local_id_bits], num_senders=1
            )
            self.connection_count = 0
            self.exp_connects = 1
            self.RcvData()

        log.info(
            f'[CONFIG] Party {self.roleNumber}: negotiated score_bit_len='
            f'{self.negotiatedScoreBitLen}, id_bit_len={self.negotiatedIdBitLen} '
            f'(local need: score={local_score_bits}, id={local_id_bits})'
        )

    def EncryptScores(self, inputValues):
        enc_local_topk  = []
        use_ec = isinstance(self.ElGamalInfo, ECElGamal)

        if self.partitionScheme == 'horizontal' and use_ec:



            all_pks = [self.ElGamalPubKeys[w].k for w in range(self.numberWorkers)]
            Y_total = all_pks[0].copy()
            for pk in all_pks[1:]:
                Y_total = Y_total + pk
            Y_total_ptr = Y_total._ptr
            g_order     = self.ElGamalInfo.p
            gen_r       = self.ElGamalInfo.gen_r

            def _encrypt_entry(entry_tmp):







                r = gen_r()
                R, S = encrypt_bulk_nolock(int(entry_tmp.ID), Y_total_ptr, r, g_order)
                entry_tmp.ID = [R, S]


                zero_out = []
                for encode_val in entry_tmp.ZeroEncoding:
                    r = gen_r()
                    R, S = encrypt_bulk_nolock(int(encode_val), Y_total_ptr, r, g_order)
                    zero_out.append([R, S])
                entry_tmp.ZeroEncoding = zero_out


                one_out = []
                for encode_val in entry_tmp.OneEncoding:
                    r = gen_r()
                    R, S = encrypt_bulk_nolock(int(encode_val), Y_total_ptr, r, g_order)
                    one_out.append([R, S])
                entry_tmp.OneEncoding = one_out
                return entry_tmp

            env_threads = os.environ.get("FEDTOPK_ENCRYPT_THREADS") or os.environ.get("FEDTOPK_MMB_THREADS")
            if env_threads is not None:
                try:
                    n_workers = int(env_threads)
                except Exception:
                    n_workers = mp.cpu_count()
            else:
                n_workers = mp.cpu_count()
            n_workers = max(1, min(len(inputValues), n_workers))
            t_enc0 = time.time()
            if n_workers > 1:
                with ThreadPoolExecutor(max_workers=n_workers) as pool:
                    enc_local_topk = list(pool.map(_encrypt_entry, inputValues))
            else:
                enc_local_topk = [_encrypt_entry(e) for e in inputValues]
            log.debug(f'[PERF] EncryptScores (EC parallel n_workers={n_workers}): '
                      f'{time.time()-t_enc0:.3f}s for {len(inputValues)} entries')
            return enc_local_topk

        for entry_tmp in inputValues:
            if self.partitionScheme == 'horizontal':

                r_party = ElGamal.gen_r(self.ElGamalInfo)
                ID_tmp = gmpy2.mpz(entry_tmp.ID)
                enc_ele = ID_tmp
                for w in range(self.numberWorkers):
                    ene_ele_r, enc_ele = ElGamal.encrypt(self.ElGamalInfo, enc_ele, self.ElGamalPubKeys[w].k, r_party)
                entry_tmp.ID = [ene_ele_r, enc_ele]

                zero_encoding_out = []
                for encode_val in entry_tmp.ZeroEncoding:
                    r_party = ElGamal.gen_r(self.ElGamalInfo)
                    enc_ele_z = gmpy2.mpz(encode_val)
                    for w in range(self.numberWorkers):
                        enc_ele_zr, enc_ele_z = ElGamal.encrypt(self.ElGamalInfo, enc_ele_z, self.ElGamalPubKeys[w].k, r_party)
                    zero_encoding_out.append([enc_ele_zr, enc_ele_z])
                entry_tmp.ZeroEncoding = zero_encoding_out

                one_encoding_out = []
                for encode_val in entry_tmp.OneEncoding:
                    r_party = ElGamal.gen_r(self.ElGamalInfo)
                    enc_ele_o = gmpy2.mpz(encode_val)
                    for w in range(self.numberWorkers):
                        enc_ele_or, enc_ele_o = ElGamal.encrypt(self.ElGamalInfo, enc_ele_o, self.ElGamalPubKeys[w].k, r_party)
                    one_encoding_out.append([enc_ele_or, enc_ele_o])
                entry_tmp.OneEncoding = one_encoding_out

            elif self.partitionScheme == 'vertical':

                r_party = ElGamal.gen_r(self.ElGamalInfo)
                ID_tmp = gmpy2.mpz(entry_tmp.ID)
                enc_ele = ID_tmp
                for w in range(self.numberWorkers):
                    ene_ele_r, enc_ele = ElGamal.encrypt(self.ElGamalInfo, enc_ele, self.ElGamalPubKeys[w][1], r_party)
                entry_tmp.ID = [ene_ele_r, enc_ele]

                enc_ele_tmp = gmpy2.mpz(entry_tmp.value)
                r_p = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
                enc_ele_tmp_p = Paillier.encrypt(self.PaillierHelper, enc_ele_tmp, pkey=self.PaillierPubKeys[0].pkey, r=r_p)
                enc_ele_tmp_p_inv = gmpy2.invert(enc_ele_tmp_p, gmpy2.mpz(self.PaillierPubKeys[0].pkey.usquare))
                r_party = ElGamal.gen_r(self.ElGamalInfo)
                enc_ele = enc_ele_tmp_p
                r_party_inv = ElGamal.gen_r(self.ElGamalInfo)
                enc_ele_inv = enc_ele_tmp_p_inv
                for w in range(self.numberWorkers):
                    ene_ele_r, enc_ele = ElGamal.encrypt(self.ElGamalInfo, enc_ele, self.ElGamalPubKeys[w][1], r_party)
                    ene_ele_r_inv, enc_ele_inv = ElGamal.encrypt(self.ElGamalInfo, enc_ele_inv, self.ElGamalPubKeys[w][1], r_party_inv)
                entry_tmp.encValue = [ene_ele_r, enc_ele]
                entry_tmp.encValueInvert = [ene_ele_r_inv, enc_ele_inv]

            enc_local_topk.append(entry_tmp)
        return enc_local_topk

    def SortedAccess(self, number_of_IDs):
        access_ID_tmp = range(self.sortedAccessInd, self.sortedAccessInd + number_of_IDs)
        self.sendData = self.data[access_ID_tmp]
        self.sortedAccessInd += 1

    def RandomAccess(self, ID):
        self.sendData = self.data[ID]

    def _send_vertical_input(self, destination, code, entries, round_id):
        if self.verticalMode == 'VariantI2':

            self.SendDirect(self.roleNumber, destination, code, entries,
                            num_senders=1, round_id=round_id)
        else:
            self.SendData(self.roleNumber, destination, code, entries, True, 1)

    def send_threshold_aggregation(self, count_ind):









        if self.security_level == 'secure':
            self.currentIDsum = [1, 1]
        elif self.security_level == 'nonsecure':
            self.currentIDsum = 0


        local_send_vals = []
        for ind in range(count_ind, count_ind + 1):
            send_val = self._sorted_send_val_at(ind)
            self.sumID = send_val[0] - 1


            entry_tmp = EntryStorage()
            entry_tmp.ID = send_val[0]
            entry_tmp.noEncID = send_val[0]
            entry_tmp.value = send_val[1]
            local_send_vals.append(entry_tmp)

        if self.security_level == 'secure':
            enc_local_topk = self.EncryptScores(local_send_vals)
        else:
            enc_local_topk = local_send_vals


        log.debug('Sending TA at proc: ' + str(self.roleNumber))
        destination_role_number = self.get_round_leader(round_id=count_ind)
        num_senders = 1
        self._send_vertical_input(destination_role_number, 'TA', enc_local_topk, count_ind)


        elapsed_time = round(time.time() - self.startTime, 5)
        log.debug(f'Elapsed time start TA round: {elapsed_time}')

        if self.transport_kind == "manager":
            try:
                log.debug('waiting at proc after TA: ' + str(self.roleNumber))
                self.manager.wait1().wait()
            except BrokenBarrierError:
                log.debug('barrier3 err')
                pass


        if self.security_level == 'secure':
            self.currentIDsum = enc_local_topk[0].encValue
            self.currentIDsumInvert = enc_local_topk[0].encValueInvert
        else:
            self.currentIDsum = enc_local_topk[0].value

        return enc_local_topk, send_val

    def _sorted_send_val_at(self, sorted_pos):
        if self.scores is None or len(self.scores) == 0:
            raise RuntimeError("Cannot access sorted scores before CalculateScores")
        clamped_pos = min(max(int(sorted_pos), 0), len(self.scores) - 1)
        ranked_ind = self.scores.index[clamped_pos]
        return [int(ranked_ind), int(self.scores.loc[ranked_ind])]

    def _entry_from_send_val(self, send_val):
        entry_tmp = EntryStorage()
        entry_tmp.ID = send_val[0]
        entry_tmp.noEncID = send_val[0]
        entry_tmp.value = send_val[1]
        entry_tmp.party = self.roleNumber
        return entry_tmp

    def _sample_dummy_score(self):
        upper_bound = self.betaDummyScore
        if self.scores is not None and len(self.scores) > 0:
            upper_bound = min(upper_bound, int(self.scores.min()) - 1)

        for _ in range(16):
            score = upper_bound - deterministic_randbelow(self.betaDummySpan, "party-beta-dummy", self.roleNumber)
            if score not in self._betaDummyScoresUsed:
                self._betaDummyScoresUsed.add(score)
                return score

        score = upper_bound - self.betaDummySpan - len(self._betaDummyScoresUsed) - 1
        self._betaDummyScoresUsed.add(score)
        return score

    def _dummy_entry(self, count_ind, dummy_ind):
        dummy_id = int(len(self.scoresOT) + 1 + (self.roleNumber * 1000000) + (count_ind * self.betaAccess) + dummy_ind)
        entry_tmp = EntryStorage()
        entry_tmp.ID = dummy_id
        entry_tmp.noEncID = dummy_id
        entry_tmp.value = self._sample_dummy_score()
        entry_tmp.party = self.roleNumber
        if getattr(self, "betaDiag", False):
            log.debug(
                f'[BETA_DUMMY] party={self.roleNumber} round={count_ind} '
                f'dummy_ind={dummy_ind} id={dummy_id} value={entry_tmp.value}'
            )
        return entry_tmp

    def prepare_beta_round(self, count_ind, beta_override=None, real_count_override=None):

        beta = self.betaAccess if beta_override is None else max(1, int(beta_override))
        if real_count_override is None:
            real_count = random.randint(1, beta)
        else:
            real_count = max(1, min(int(real_count_override), beta))
        start_pos = self.sortedAccessInd

        real_send_vals = [
            self._sorted_send_val_at(start_pos + offset)
            for offset in range(real_count)
        ]
        self.sortedAccessInd += real_count

        real_entries = [self._entry_from_send_val(send_val) for send_val in real_send_vals]
        enc_real_entries = self.EncryptScores(real_entries)

        threshold_entry = enc_real_entries[-1]
        destination_role_number = self.get_round_leader(round_id=count_ind)
        self._send_vertical_input(destination_role_number, 'TA', [threshold_entry], count_ind)

        elapsed_time = round(time.time() - self.startTime, 5)
        log.debug(
            f'[BETA] Party {self.roleNumber} round={count_ind} beta={beta} '
            f'real={real_count} dummy={beta - real_count} threshold_id={threshold_entry.noEncID} '
            f'elapsed={elapsed_time}'
        )

        if self.transport_kind == "manager":
            try:
                log.debug('waiting at proc after beta TA: ' + str(self.roleNumber))
                self.manager.wait1().wait()
            except BrokenBarrierError:
                log.debug('barrier3 err')
                pass

        real_query_indexes = [send_val[0] - 1 for send_val in real_send_vals]
        available_cover_indexes = [
            idx for idx in range(len(self.scoresOT))
            if idx not in set(real_query_indexes)
        ]
        if not available_cover_indexes:
            available_cover_indexes = list(range(len(self.scoresOT)))

        access_records = []
        for access_ord, query_index in enumerate(real_query_indexes):
            access_records.append({
                "ordinal": access_ord,
                "query_index": int(query_index),
                "real": True,
                "entry": enc_real_entries[access_ord],
            })

        cover_count = beta - real_count
        if len(available_cover_indexes) >= cover_count:
            cover_indexes = random.sample(available_cover_indexes, cover_count)
        else:
            cover_indexes = [int(random.choice(available_cover_indexes)) for _ in range(cover_count)]

        for cover_offset, query_index in enumerate(cover_indexes):
            access_ord = real_count + cover_offset
            access_records.append({
                "ordinal": access_ord,
                "query_index": int(query_index),
                "real": False,
                "entry": None,
            })

        random.shuffle(access_records)
        for new_ord, record in enumerate(access_records):
            record["wire_ordinal"] = new_ord

        return access_records, real_count

    def send_beta_pir_queries(self, access_records, count_ind):

        self.pir_queries = []
        round_id = count_ind
        self._beta_offsets = {}
        self._expected_pr_count = (self.numberParties - 1) * len(access_records)

        query_payloads = []
        for record in access_records:
            ele_index = record["query_index"]
            wire_ordinal = record["wire_ordinal"]
            index = self.pir_client.get_fv_index(ele_index)
            self._beta_offsets[wire_ordinal] = self.pir_client.get_fv_offset(ele_index)
            self.pir_client.generate_query(index)
            client_string = sealp.StringStreamR()
            self.pir_client.generate_serialized_query(index, client_string)
            query_payloads.append((wire_ordinal, ele_index, client_string))

        def _send_pq(p):
            if p == self.roleNumber:
                return None
            try:
                for wire_ordinal, ele_index, client_string in query_payloads:
                    send_query = (self.roleNumber, client_string, ele_index, wire_ordinal, round_id)
                    self._send_party_peer(p, 'PQ', send_query)
                return p
            except Exception as e:
                log.debug(f"Failed to send beta PQ to {p}: {e}")
                return None

        targets = [p for p in range(self.numberParties) if p != self.roleNumber]
        if targets:
            max_workers = min(len(targets), os.cpu_count())
            with ThreadPoolExecutor(max_workers=max_workers) as exe:
                futures = {exe.submit(_send_pq, p): p for p in targets}
                for fut in as_completed(futures):
                    try:
                        _ = fut.result()
                    except Exception as e:
                        log.debug(f"Exception while sending beta PQ: {e}")

        expected_pq = (self.numberParties - 1) * len(access_records)
        collected = self._collect_party_messages('PQ', expected_pq, round_id)
        self.pir_queries = collected
        return collected

    def process_beta_query_replies(self, received_pr_msgs, access_records):

        if self.security_level != 'secure':
            raise RuntimeError("process_beta_query_replies is only for secure vertical mode")

        record_by_wire = {record["wire_ordinal"]: record for record in access_records}
        replies_by_wire = {record["wire_ordinal"]: [] for record in access_records}

        def _decode_one(msg_data):
            wire_ordinal = msg_data[3] if len(msg_data) >= 5 else 0
            reply_deserial = self.pir_client.deserialize_reply(msg_data[1])
            elems = self.pir_client.decode_reply(reply_deserial, self._beta_offsets[wire_ordinal])
            c, c_inv = self.pir_to_encrypted_pair(elems)
            return (wire_ordinal, c, c_inv)

        dual_role = os.environ.get("FEDTOPK_DUAL_ROLE", "0") == "1"
        default_parallel = "1" if dual_role else "0"
        decode_parallel_enabled = os.environ.get("FEDTOPK_PIR_DECODE_PARALLEL", default_parallel) == "1"
        use_parallel = (
            decode_parallel_enabled
            and int(getattr(self, "betaAccess", 1)) > 1
            and len(received_pr_msgs) >= 4
        )
        if use_parallel:
            max_workers = min(len(received_pr_msgs), max(2, os.cpu_count()))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                decoded_pairs = list(executor.map(_decode_one, received_pr_msgs))
        else:
            decoded_pairs = [_decode_one(msg_data) for msg_data in received_pr_msgs]

        for wire_ordinal, c, c_inv in decoded_pairs:
            replies_by_wire[wire_ordinal].append((c, c_inv))

        real_candidates = []
        for wire_ordinal, replies in replies_by_wire.items():
            record = record_by_wire[wire_ordinal]
            if not record["real"]:
                continue

            entry_tmp = record["entry"]
            sum0, sum1 = entry_tmp.encValue
            inv0, inv1 = entry_tmp.encValueInvert
            for c, c_inv in replies:
                sum0 = sum0 * c[0]
                sum1 = sum1 * c[1]
                inv0 = inv0 * c_inv[0]
                inv1 = inv1 * c_inv[1]
            entry_tmp.encValue = [sum0, sum1]
            entry_tmp.encValueInvert = [inv0, inv1]
            real_candidates.append(entry_tmp)

        return real_candidates

    def send_beta_score_generation(self, real_candidates, count_ind):
        sg_per_party = max(1, int(getattr(self, "betaSgPerParty", 1)))
        real_to_send = list(real_candidates)

        dummy_count = max(0, sg_per_party - len(real_to_send))
        dummy_entries = [self._dummy_entry(count_ind, i) for i in range(dummy_count)]
        enc_dummy_entries = self.EncryptScores(dummy_entries) if dummy_entries else []
        local_send_SG = list(real_to_send) + enc_dummy_entries
        random.shuffle(local_send_SG)

        destination_role_number = self.get_round_leader(round_id=count_ind)
        testDuration = time.time()
        self._send_vertical_input(destination_role_number, 'SG', local_send_SG, count_ind)

        self.connection_count = 0
        self.exp_connects = 1


        self.RcvData(expected_msg_codes=('TR', 'QR'))
        if hasattr(self, 'topKreturn') and self.topKreturn is not None:
            msg_id = 'QR'
            msg_data = self.topKreturn
        else:
            msg_id = 'TR'
            msg_data = None

        log.debug(
            f'[BETA] Party {self.roleNumber} sent SG real_in={len(real_candidates)} '
            f'real_out={len(real_to_send)} dummy={dummy_count} '
            f'sg_per_party={sg_per_party}; duration={round(time.time() - testDuration, 5)}'
        )
        if getattr(self, "betaDiag", False):
            sent_diag = [(int(e.noEncID), int(e.value)) for e in local_send_SG]
            log.debug(f'[BETA_SG_DIAG] party={self.roleNumber} round={count_ind} entries={sent_diag}')
        return msg_id, msg_data

    def setup_pir_database(self):

        if self.security_level == 'secure':

            if not len(self.db_enc):
                log.debug('PIR db encrypt start...')


                for role_num in range(self.numberParties):
                    if role_num != self.roleNumber:
                        log.debug(f'Sending gk to: {role_num} at proc {self.roleNumber}')
                        self.SendDirect(self.roleNumber, role_num, 'GK', self.galois_keys_bytes, num_senders=1)
                        self.calc_data_size([self.roleNumber, 'GK', self.galois_keys_bytes])
                        log.debug(f'Sent GK via SendDirect to {role_num}')


                log.debug(f'Receiving GK at proc {self.roleNumber}')

                for role_num in range(self.numberParties - 1):
                    if self.transport_kind == "grpc":



                        from transport.inbox import Inbox
                        if not hasattr(self, '_inbox') or self._inbox is None:
                            self._inbox = Inbox()
                        envelope = self._inbox.get(msg_codes=('GK',), timeout_s=30)
                        msg_rcv = [envelope.src, envelope.msg_code, envelope.payload]
                    else:

                        get_queue_fxn_tmp = self.q(self.roleNumber)
                        msg_rcv = get_queue_fxn_tmp().get()

                    gk_ind = msg_rcv[0]
                    gk_keys_bytes = msg_rcv[2]


                    newFilePath = './src/tmp_galois_keys/gk' + str(self.roleNumber) + str(gk_ind) + '.bin'
                    writeInfo = bytearray(gk_keys_bytes)
                    with open(newFilePath, "wb") as newFile:
                        newFile.write(writeInfo)


                    gk = seal.GaloisKeys()
                    gk_context = seal.SEALContext(self.enc_params)
                    gk.load(gk_context, newFilePath)
                    self.pir_server.set_galois_key(gk_ind, gk)

                log.debug('Done receiving GK proc: ' + str(self.roleNumber))


                if self.transport_kind == "manager":
                    try:
                        log.debug('waiting at proc after GK: ' + str(self.roleNumber))
                        self.manager.wait2().wait()
                    except BrokenBarrierError:
                        log.debug('barrier4 err')
                        pass

                if self.roleNumber == 0:

                    elapsed_time = round(time.time() - self.startTime, 5)
                    log.debug('Elapsed time GK: ' + str(elapsed_time))


            if not len(self.db_enc):
                if self.roleNumber == 0 and picklingFlag:
                    log.debug('Pickling party obj for unit testing...')
                    dump_file_name = './unit_test_party_input'


                    store_attr = ['PaillierPubKeys', 'ElGamalInfo', 'ElGamalPubKeys']
                    dump_dict = {}

                    for attr in store_attr:
                        dump_dict[attr] = self.__dict__[attr]


                self.db_enc_pair = self.pir_encrypt_database()

                if self.roleNumber == 0 and picklingFlag:
                    dump_dict['Expected Output'] = self.db_enc

                    with open(dump_file_name, "wb") as fp:
                        pickle.dump(dump_dict, fp)

                size_per_item = self.pir_component_bytes * 4
                number_of_items = len(self.scoresOT)
                self.pir_server.wrap_database(self.db_enc, number_of_items, size_per_item)
                self.pir_server.preprocess_database()


                elapsed_time = round(time.time() - self.startTime, 5)
                log.debug('Elapsed time PIR setup: ' + str(elapsed_time))

    def send_pir_queries(self, count_ind):










        self.pir_queries = []
        self._expected_pr_count = self.numberParties - 1
        ele_index = self.sumID

        if self.security_level == 'secure':
            index = self.pir_client.get_fv_index(ele_index)
            self.offset = self.pir_client.get_fv_offset(ele_index)


            query = self.pir_client.generate_query(index)


            client_string = sealp.StringStreamR()
            output_size = self.pir_client.generate_serialized_query(index, client_string)

        log.debug('Sending PQ at proc: ' + str(self.roleNumber))



        round_id = count_ind

        def _send_pq(p, round_id=round_id):





            if p == self.roleNumber:
                return None

            try:
                if self.security_level == 'secure':

                    sendQuery = (self.roleNumber, client_string, ele_index, round_id)
                else:

                    sendQuery = (self.roleNumber, ele_index, round_id)

                self._send_party_peer(p, 'PQ', sendQuery)
                return p
            except Exception as e:
                log.debug(f"Failed to send PQ to {p}: {e}")
                return None

        targets = [p for p in range(self.numberParties) if p != self.roleNumber]
        if targets:
            max_workers = min(len(targets), os.cpu_count())
            with ThreadPoolExecutor(max_workers=max_workers) as exe:
                futures = {exe.submit(_send_pq, p): p for p in targets}
                for fut in as_completed(futures):
                    try:
                        _ = fut.result()
                    except Exception as e:
                        log.debug(f"Exception while sending PQ: {e}")

        expected_pq = self.numberParties - 1
        collected = self._collect_party_messages('PQ', expected_pq, round_id)
        self.pir_queries = collected

        return collected

    def process_and_reply_queries(self, count_ind):








        round_id = count_ind






        def _send_reply(payload_tuple):




            try:
                dest_role, payload = payload_tuple
                self._send_party_peer(dest_role, 'PR', payload)
                return True
            except Exception as e:
                log.debug(f"_send_reply failed for dest {payload_tuple[0]}: {e}")
                return False


        send_payloads = []

        if self.security_level == 'secure':

            for query_tmp in self.pir_queries:
                try:
                    payload_round = query_tmp[-1]
                except Exception:
                    payload_round = round_id

                dest = query_tmp[0]
                if query_tmp[-1] == -1:
                    qid = query_tmp[1]
                    payload = [dest, -1, qid, payload_round]
                else:
                    client_string_tmp = query_tmp[1]
                    query_id = query_tmp[2]
                    access_ord = query_tmp[3] if len(query_tmp) >= 5 else None
                    server_string = sealp.StringStreamR()
                    query = self.pir_server.deserialize_query(client_string_tmp)
                    reply = self.pir_server.generate_reply(query, dest)
                    self.pir_server.serialize_reply(reply, server_string)
                    if access_ord is None:
                        payload = [dest, server_string, query_id, payload_round]
                    else:
                        payload = [dest, server_string, query_id, access_ord, payload_round]
                send_payloads.append((dest, payload))
        else:

            for query_tmp in self.pir_queries:
                try:
                    payload_round = query_tmp[-1]
                except Exception:
                    payload_round = round_id
                dest = query_tmp[0]
                if query_tmp[-1] == -1:
                    qid = query_tmp[1]
                    payload = [dest, -1, qid, payload_round]
                    send_payloads.append((dest, payload))
                else:
                    query_id = query_tmp[1]
                    access_ord = query_tmp[2] if len(query_tmp) >= 4 else None

                    if query_id < 0 or query_id >= len(self.scoresOT):
                        log.debug(f"Out-of-range query_id {query_id} at proc {self.roleNumber}; skipping")
                        continue

                    val_return = self.scoresOT.iloc[query_id]
                    if access_ord is None:
                        payload = [dest, val_return, query_id, payload_round]
                    else:
                        payload = [dest, val_return, query_id, access_ord, payload_round]
                    send_payloads.append((dest, payload))


        if send_payloads:
            max_workers = min(len(send_payloads), os.cpu_count())

            futures = [self.io_executor.submit(_send_reply, p) for p in send_payloads]
            for fut in futures:
                try:
                    _ = fut.result()
                except Exception as e:
                    log.debug(f"Exception while sending PR: {e}")


        expected_pr = getattr(self, '_expected_pr_count', self.numberParties - 1)
        return self._collect_party_messages('PR', expected_pr, round_id)

    def process_query_replies(self, received_pr_msgs, count_ind):






        if self.security_level == 'secure':
            def _decode_one(msg_data):
                reply_deserial = self.pir_client.deserialize_reply(msg_data[1])
                elems = self.pir_client.decode_reply(reply_deserial, self.offset)
                return self.pir_to_encrypted_pair(elems)

            dual_role = os.environ.get("FEDTOPK_DUAL_ROLE", "0") == "1"
            default_parallel = "1" if dual_role else "0"
            decode_parallel_enabled = os.environ.get("FEDTOPK_PIR_DECODE_PARALLEL", default_parallel) == "1"
            use_parallel = (
                decode_parallel_enabled
                and int(getattr(self, "betaAccess", 1)) > 1
                and len(received_pr_msgs) >= 4
            )
            if use_parallel:
                max_workers = min(len(received_pr_msgs), max(2, os.cpu_count()))
                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    decoded_pairs = list(executor.map(_decode_one, received_pr_msgs))
            else:
                decoded_pairs = [_decode_one(msg_data) for msg_data in received_pr_msgs]


            sum0, sum1 = self.currentIDsum
            inv0, inv1 = self.currentIDsumInvert
            for c, c_inv in decoded_pairs:
                sum0 = sum0 * c[0]
                sum1 = sum1 * c[1]
                inv0 = inv0 * c_inv[0]
                inv1 = inv1 * c_inv[1]
            self.currentIDsum = [sum0, sum1]
            self.currentIDsumInvert = [inv0, inv1]
        else:

            add_sum = sum(msg_data[1] for msg_data in received_pr_msgs)
            self.currentIDsum += add_sum

            elapsed_time = round(time.time() - self.startTime, 5)
            log.debug(f'Elapsed time end retrieval: {elapsed_time}')

    def send_score_generation(self, enc_local_topk, send_val, count_ind):











        destination_role_number = self.get_round_leader(round_id=count_ind)
        num_senders = 1
        local_send_SG = []
        obj_SG_tmp = EntryStorage()
        obj_SG_tmp.noEncID = send_val[0]
        obj_SG_tmp.value = send_val[1]
        obj_SG_tmp.party = self.roleNumber
        if self.security_level == 'secure':
            obj_SG_tmp.ID = enc_local_topk[0].ID

        obj_SG_tmp.encValue = self.currentIDsum
        obj_SG_tmp.encValueInvert = self.currentIDsumInvert

        local_send_SG.append(obj_SG_tmp)

        testDuration = time.time()

        self._send_vertical_input(destination_role_number, 'SG', local_send_SG, count_ind)


        self.connection_count = 0
        self.exp_connects = 1
        self.RcvData(expected_msg_codes=('TR', 'QR'))


        if hasattr(self, 'topKreturn') and self.topKreturn is not None:
            msg_id = 'QR'
            msg_data = self.topKreturn
        else:
            msg_id = 'TR'
            msg_data = None



        elapsed_time = time.time()

        log.debug(f'Duration time end SG round: {round(elapsed_time - testDuration, 5)}')

        return msg_id, msg_data

    def ProcessLoop(self):










        if self.transport_kind == "manager":
            self.connect_to_manager()
        self.SetupSocket()


        if self.security_level == 'secure':
            if self.partitionScheme == 'horizontal':




                expected_key_messages = self.numberWorkers + 1
            elif self.partitionScheme == 'vertical':




                expected_key_messages = self.numberWorkers + 2

            log.debug(f'Party {self.roleNumber} expecting {expected_key_messages} key messages in {self.partitionScheme} mode')


            for rcv_count in range(expected_key_messages):
                self.connection_count = rcv_count
                self.exp_connects = rcv_count + 1
                self.RcvData(expected_msg_codes=('EK', 'PK', 'GP'))


            log.debug(f'Party {self.roleNumber} received all {expected_key_messages} key messages')


        if self.transport_kind == "manager":
            try:
                log.debug('Waiting at key barrier proc: ' + str(self.roleNumber))
                self.manager.wait0().wait()
                log.debug('Key barrier broken at proc: ' + str(self.roleNumber))
            except BrokenBarrierError:
                pass


        if self.role == 'query_originator':
            num_senders = 1
            for i in range(self.numberParticipants):
                if i != self.roleNumber:

                    query_msg = [self.queryWeights, self.k]
                    if self.partitionScheme == 'vertical':
                        metadata = {"vertical_mode": self.verticalMode}
                        if self.verticalMode in ("NoPrune", "FullScan", "VariantI2", "VariantI3"):
                            metadata["dataset_rows"] = len(self.data)
                        if self.verticalMode == "FullScan":
                            metadata["full_scan_selection"] = configured_full_scan_selection()
                        if self.verticalMode == "VariantI2":
                            metadata["i2_protocol"] = I2_PROTOCOL
                        configure_query(self, metadata)
                        query_msg.append(metadata)

                    wait_for_ready = (self.transport_kind == "grpc")
                    self.SendDirect(self.roleNumber, i, 'QW', query_msg, num_senders=1, wait_ready=wait_for_ready)
                    self.calc_data_size(query_msg)


        elif self.role == 'party':

            self.connection_count = 0
            self.exp_connects = 1
            self.RcvData(expected_msg_codes=('QW',))

            log.debug('k = ' + str(self.k))


        self.CalculateScores()


        if self.transport_kind == "manager":
            try:
                log.debug('Waiting at QW proc: ' + str(self.roleNumber))
                self.manager.wait0().wait()
            except BrokenBarrierError:
                pass

        if self.partitionScheme == 'horizontal':

            local_topk      = []
            local_topk_tmp  = self.scores[:self.k].tolist()
            for ind in range(0, self.k):
                local_topk.append([int(self.scores.index[ind]), [int(local_topk_tmp[ind])]])
            local_topk_encoding = []
            score_bit_len = COMPARATOR_BIT_LEN



            composite_bit_len = score_bit_len + ID_BIT_LEN
            if local_topk:
                max_score = max(abs(v[1][0]) for v in local_topk)
                max_id    = max(v[0] for v in local_topk)
                min_score_bits = derive_bit_length(max_score)
                min_id_bits    = derive_bit_length(max_id)
                log.info(
                    f'[CONFIG] Party {self.roleNumber}: score_bit_len={score_bit_len}, '
                    f'ID_BIT_LEN={ID_BIT_LEN}, composite_bit_len={composite_bit_len} | '
                    f'data needs score={min_score_bits}b (max={max_score}), '
                    f'id={min_id_bits}b (max={max_id})'
                )
                if min_score_bits > score_bit_len:
                    raise ValueError(
                        f'COMPARATOR_BIT_LEN={score_bit_len} is too small for '
                        f'max_score={max_score} (needs {min_score_bits} bits). '
                        f'Set FEDTOPK_COMP_BITLEN>={min_score_bits} in environment.'
                    )
                if min_id_bits > ID_BIT_LEN:
                    raise ValueError(
                        f'ID_BIT_LEN={ID_BIT_LEN} is too small for '
                        f'max_id={max_id} (needs {min_id_bits} bits). '
                        f'Set FEDTOPK_ID_BITLEN>={min_id_bits} in environment.'
                    )
            for val in local_topk:
                entry_tmp = EntryStorage()
                score    = val[1][0]
                item_id  = val[0]



                composite = (score << ID_BIT_LEN) | item_id
                zeroSet = Encoding.calcZeroEncoding(self, composite, composite_bit_len)
                oneSet  = Encoding.calcOneEncoding(self, composite, composite_bit_len)
                entry_tmp.ID = item_id
                entry_tmp.noEncID = item_id
                entry_tmp.value   = score
                entry_tmp.ZeroEncoding = zeroSet
                entry_tmp.OneEncoding  = oneSet
                local_topk_encoding.append(entry_tmp)

            if self.security_level == 'secure':
                enc_local_topk = self.EncryptScores(local_topk_encoding)
            else:
                enc_local_topk = local_topk_encoding

            destination_role_number = self.get_round_leader()
            num_senders = 1



            self.SendData(self.roleNumber, destination_role_number, 'ST', time.time(), False, num_senders)
            kv_out = enc_local_topk
            if self.security_level == 'secure':
                if isinstance(self.ElGamalInfo, ECElGamal):
                    kv_out = encode_ec_entry_batch(enc_local_topk)
                else:
                    kv_out = encode_entry_batch(enc_local_topk, self.ElGamalInfo.p)
            self.SendData(self.roleNumber, destination_role_number, 'KV', kv_out, True, num_senders)


            self.connection_count, self.exp_connects = 0, 1
            self.RcvData(expected_msg_codes=('QR',))


        elif self.partitionScheme == 'vertical' and self.verticalMode == 'VariantI2':
            from vertical_variant_i2 import run_party
            run_party(self)

        elif self.partitionScheme == 'vertical' and self.verticalMode == 'FullScan':
            from vertical_full_scan import run_party
            run_party(self)

        elif self.partitionScheme == 'vertical':
            if self.roleNumber == 0:

                elapsed_time = round(time.time() - self.startTime, 5)
                log.debug('Elapsed time at entry point: ' + str(elapsed_time))


            if self.security_level == 'secure':
                self.gen_p = Paillier.gen_r(self.PaillierHelper, self.PaillierPubKeys[0].pkey)
                self.gen_e = ElGamal.gen_r(self.ElGamalInfo)
                self.pir_init()


            count_ind = 0
            while True:
                self.set_protocol_round(count_ind)
                if (
                    self.security_level == 'secure'
                    and (
                        self.betaAccess > 1
                        or (self.betaAccess == 1 and count_ind == 0)
                    )
                ):
                    if self.betaAccess == 1 and count_ind == 0:
                        access_records, _ = self.prepare_beta_round(
                            count_ind,
                            beta_override=self.k,
                            real_count_override=self.k,
                        )
                    else:
                        access_records, _ = self.prepare_beta_round(count_ind)


                    self.setup_pir_database()


                    self.send_beta_pir_queries(access_records, count_ind)


                    received_pr_msgs = self.process_and_reply_queries(count_ind)


                    real_candidates = self.process_beta_query_replies(received_pr_msgs, access_records)


                    msg_id, msg_data = self.send_beta_score_generation(real_candidates, count_ind)
                else:

                    enc_local_topk, send_val = self.send_threshold_aggregation(count_ind)


                    self.setup_pir_database()


                    self.send_pir_queries(count_ind)


                    received_pr_msgs = self.process_and_reply_queries(count_ind)


                    self.process_query_replies(received_pr_msgs, count_ind)


                    msg_id, msg_data = self.send_score_generation(enc_local_topk, send_val, count_ind)

                count_ind += 1

                if not self.checkTA:
                    break

        query_answer = []
        for id_ret in self.topKreturn:
            if isinstance(id_ret, ECPoint):

                if self.data is not None:

                    max_candidate = int(len(self.data) * self.numberParties) + 10
                else:
                    max_candidate = 100000
                decoded = decode_point(id_ret, max_val=max_candidate)
                query_answer.append(int(decoded))
            else:
                query_answer.append(int(id_ret))

        log.info('Query return = ' + str(query_answer) + ' at proc: ' + str(self.roleNumber))

        if self.roleNumber == 1 and self.security_level == 'secure':
            log.info('Expected: ' + str(self.expected_answer) + ', Received: ' + str(query_answer))
            if ASSERT_EXPECTED:
                if self.expected_answer is None:
                    log.warning(
                        '[VERIFY] FEDTOPK_DEBUG / FEDTOPK_ASSERT_EXPECTED is on but '
                        'expected_answer was not computed (only party 1 receives it). '
                        'Skipping assertion.'
                    )
                else:
                    assert query_answer == self.expected_answer, (
                        f'Top-k mismatch!\n'
                        f'  Expected: {self.expected_answer}\n'
                        f'  Received: {query_answer}'
                    )
                    log.info('[VERIFY] Correct answer returned.')

        log.info('Party ' + str(self.roleNumber) + ', finished process loop!')
        if self.security_level == 'secure' and self.partitionScheme == 'vertical' and self.verticalMode not in ('FullScan', 'VariantI2'):
            self.cleanup_pir_native()
        log.info('Proc ' + str(self.roleNumber) + ' sent ' + str(self.CommunicationMB) + ' total bytes of data')

        if self.partitionScheme == 'horizontal':

            num_senders = 1
            for w in range(self.numberWorkers - 1):
                self.SendData(self.roleNumber, (self.numberParties + w + 1), 'XX', [], False, num_senders)
        elif self.partitionScheme == 'vertical' and self.verticalMode != 'FullScan':

            num_senders = 1
            for w in range(self.numberWorkers - 1):
                self.SendData(self.roleNumber, (self.numberParties + w + 1), 'XX', [], False, num_senders)


        self.cleanup()
        log.info('Proc ' + str(self.roleNumber) + ' has terminated')



def setupParty(unitTest=False):

    start_time = time.time()

    try:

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
        log.debug('Party set using inputs...')
    except:
        log.debug('Using default inputs...')
        dataset          = 'raisin'
        norm_type        = 'l1'
        query_weights_in = '1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1'
        k_in             = '4'
        num_parties      = 3
        num_workers      = 3
        partition_scheme = 'vertical'
        security_level   = 'secure'
        role_number      = 1
        address_list     = ['localhost'] * (num_parties + num_workers)

    seed_process("party", role_number)
    if deterministic_enabled():
        try:
            import security.elgamal as _elgamal
            _elgamal.rand = gmp_random_state("elgamal", "party", role_number)
        except Exception:
            pass
        try:
            import security.paillier as _paillier
            _paillier.rand = gmp_random_state("paillier", "party", role_number)
        except Exception:
            pass


    log.debug(f'party: DATASET={dataset},NORM_TYPE={norm_type},QW={query_weights_in},k={k_in},num_p={num_parties},num_w={num_workers},role_num={role_number},adds={address_list}')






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


    e_key_len   = int(os.environ.get("FEDTOPK_EG_KEY_LEN", "256" if partition_scheme == "vertical" else "224"))
    e_bit_len   = int(os.environ.get("FEDTOPK_EG_BIT_LEN", "3072" if partition_scheme == "vertical" else "2048"))
    log.info(f'[CONFIG] ElGamal key_len={e_key_len}, bit_len={e_bit_len}')





    transport_kind = os.environ.get("FEDTOPK_TRANSPORT")
    if not transport_kind:
        if partition_scheme == "vertical":
            transport_kind = os.environ.get("FEDTOPK_VERTICAL_TRANSPORT", "grpc")
        else:
            transport_kind = "grpc"
    CE = CommunicationEnvironment(allAddresses, num_parties, num_workers, roles, transport_kind=transport_kind)



    data_prepath = './data/processed'
    print(f"dataset = {dataset}")
    if norm_type == 'l1':
        if dataset == 'raisin':
            file_path = f'{data_prepath}/l1_raisin.csv'
        elif dataset == 'housing':
            file_path = f'{data_prepath}/l1_housing.csv'
        elif dataset == 'dry_bean':
            file_path = f'{data_prepath}/l1_drybean.csv'
        elif dataset == 'wine_quality':
            file_path = f'{data_prepath}/l1_winequality.csv'
        elif dataset == 'shuttle':
            file_path = f'{data_prepath}/l1_shuttle.csv'
        elif dataset == 'bank':
            file_path = f'{data_prepath}/l1_bank.csv'
        elif dataset == 'secom':
            file_path = f'{data_prepath}/l1_secom.csv'
        elif dataset == 'diabetes':
            file_path = f'{data_prepath}/l1_diabetes.csv'
        elif dataset == 'wine':
            file_path = f'{data_prepath}/l1_wine.csv'
    elif norm_type == 'l2':
        if dataset == 'raisin':
            file_path = f'{data_prepath}/l2_raisin.csv'
        elif dataset == 'housing':
            file_path = f'{data_prepath}/l2_housing.csv'
        elif dataset == 'dry_bean':
            file_path = f'{data_prepath}/l2_drybean.csv'
        elif dataset == 'wine_quality':
            file_path = f'{data_prepath}/l2_winequality.csv'
        elif dataset == 'shuttle':
            file_path = f'{data_prepath}/l2_shuttle.csv'
        elif dataset == 'bank':
            file_path = f'{data_prepath}/l2_bank.csv'
        elif dataset == 'secom':
            file_path = f'{data_prepath}/l2_secom.csv'
        elif dataset == 'diabetes':
            file_path = f'{data_prepath}/l2_diabetes.csv'
        elif dataset == 'wine':
            file_path = f'{data_prepath}/l2_wine.csv'
    else:
        raise ValueError(f'Invalid norm_type: {norm_type}')
    print(f"file_path = {file_path}")


    attribute_cols = list(pd.read_csv(file_path, nrows = 1))
    data_series_tmp = pd.read_csv(file_path)

    num_cols = len(attribute_cols)

    QueryWeights = np.ones(num_cols)
    print(f'QW check: {query_weights_in}')
    if query_weights_in == 'exponential':

        exp_weights = []
        for col_tmp in range(num_cols):
            weight_tmp = (2 ** col_tmp)
            exp_weights.append(1 / weight_tmp)

        QueryWeights = QueryWeights * np.array(exp_weights)
    print(f"QueryWeights = {QueryWeights}")

    data_attr = data_series_tmp[attribute_cols]
    scores_tmp = data_attr * QueryWeights
    db_len = len(scores_tmp)

    t_expected_start = time.time()
    expected_scores = scores_tmp.sum(axis=1).sort_values(ascending=False)[:k]
    expected_ids    = list(expected_scores.index)
    log.debug(expected_scores)
    log.debug(f'[PERF] Expected top-k calculation took {time.time() - t_expected_start:.5f}s')


    if role_number == 1:
        partyRole = Party(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, norm_type, QueryWeights, k, startTime = start_time, expected_answer=expected_ids)
    else:
        partyRole = Party(role_numbers[role_number], roles[role_number], partition_scheme, security_level, CE, norm_type, startTime = start_time)

    if security_level == 'secure' and partyRole.verticalMode not in ('FullScan', 'VariantI2'):
        partyRole.set_pir_params(db_len, e_bit_len)


    if partition_scheme == 'horizontal':

        total_rows = len(data_series_tmp)
        rows_per_party = total_rows // num_parties
        start_row = role_number * rows_per_party
        if role_number == num_parties - 1:

            end_row = total_rows
        else:
            end_row = start_row + rows_per_party
        row_numbers = list(range(start_row, end_row))
        partyRole.ReadDataHorizontal(file_path, row_numbers)
    else:

        partyRole.ReadDataVertical(file_path)


    if not unitTest:

        partyRole.ProcessLoop()
    else:
        return partyRole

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

    log.info('[RUNTIME] party source=%s send_threads_env=%s', os.path.abspath(__file__), os.environ.get('FEDTOPK_SEND_THREADS'))

    setupParty()
