import numpy as np
import pandas as pd
import time
import sys
import math
import os
from multiprocessing import Barrier, Process, Lock, Event
from threading import Thread
from threading import BrokenBarrierError


from security.elgamal import ElGamal
from security.paillier import Paillier
from party import Party
from worker import Worker
from manager import get_ServerManager
from communication_helper import CommunicationEnvironment
from vertical_compare_security import (
	derive_budget,
	derive_paillier_bits_for_outer,
	required_paillier_bits,
	assert_protocol_invariants,
)
from addressing import parse_address_list, build_node_role_bindings





start_time = time.time()


dataset          = sys.argv[1]
norm_type        = sys.argv[2]
query_weights_in = sys.argv[3]
k_in             = sys.argv[4]
num_parties      = int(sys.argv[5])
num_workers      = int(sys.argv[6])
partition_scheme = sys.argv[7]
security_level   = sys.argv[8]
if partition_scheme == "vertical":
	assert_protocol_invariants(num_parties, num_workers)


if ',' in k_in:
	k_in = k_in[:-1]


query_weights = []

for i in query_weights_in.split(', '):

	query_weights.append(float(i))


num_participants    = num_parties + num_workers
role_numbers        = list(range(num_participants))


address_root = 'localhost'
manager_port = int(os.environ.get("MANAGER_PORT", "3999"))
address_roots = []
for worker_idx in range(num_workers):
	address_roots.append(f"{address_root}:{2001 + worker_idx}")
for party_idx in range(num_parties):
	address_roots.append(f"{address_root}:{2010 + party_idx}")
address_roots.append(f"{address_root}:{manager_port}")
allAddresses, roles = parse_address_list(address_roots, num_parties, num_workers)


QueryWeights    = np.array(query_weights)
k               = int(k_in)

if security_level == 'secure':

	e_key_len   = int(os.environ.get("FEDTOPK_EG_KEY_LEN", "256"))
	e_bit_len   = int(os.environ.get("FEDTOPK_EG_BIT_LEN", "3072"))


	eg_worker_info = []
	for w in range(num_workers):
		eg_worker_info.append(ElGamal(e_key_len, e_bit_len))

	if partition_scheme == 'vertical':
		eg_p = eg_worker_info[0].p
		if os.environ.get("FEDTOPK_VERTICAL_PAILLIER_BITS"):
			p_bit_len = required_paillier_bits()
		else:
			p_bit_len, _ = derive_paillier_bits_for_outer(int(eg_p).bit_length(), num_workers)
		pa01 = Paillier(p_bit_len)

		last_error = None
		for count in range(11):
			pa01.key_gen()
			try:
				derive_budget(pa01.get_pkey(), eg_p, num_parties, num_workers)
				break
			except RuntimeError as exc:
				last_error = exc
				print('key gen count: ' + str(count))
		else:
			raise last_error


lock = Lock()
transport_kind = os.environ.get("FEDTOPK_TRANSPORT")
if not transport_kind:
	if partition_scheme == "vertical":
		transport_kind = os.environ.get("FEDTOPK_VERTICAL_TRANSPORT", "grpc")
	else:
		transport_kind = "grpc"
CE   = CommunicationEnvironment(allAddresses, num_parties, num_workers, roles, lock, transport_kind=transport_kind)


if norm_type == 'l1':
	if dataset == 'raisin':
		file_path = './data/processed/l1_raisin.csv'
	elif dataset == 'housing':
		file_path = './data/processed/l1_housing.csv'
	elif dataset == 'dry_bean':
		file_path = './data/processed/l1_drybean.csv'
	elif dataset == 'wine_quality':
		file_path = './data/processed/l1_winequality.csv'
	elif dataset == 'shuttle':
		file_path = './data/processed/l1_shuttle.csv'
elif norm_type == 'l2':
	if dataset == 'raisin':
		file_path = './data/processed/l2_raisin.csv'
	elif dataset == 'housing':
		file_path = './data/processed/l2_housing.csv'
	elif dataset == 'dry_bean':
		file_path = './data/processed/l2_drybean.csv'
	elif dataset == 'wine_quality':
		file_path = './data/processed/l2_winequality.csv'
	elif dataset == 'shuttle':
		file_path = './data/processed/l2_shuttle.csv'



cols            = list(pd.read_csv(file_path, nrows = 1))
data_series_tmp = pd.read_csv(file_path)

data_series_tmp.index += 1
scores_tmp      = data_series_tmp * QueryWeights
db_len          = len(scores_tmp)

expected_scores = scores_tmp.sum(axis=1).sort_values(ascending=False)[:k]
expected_ids    = list(expected_scores.index)
expected_ids.reverse()
if __name__ == '__main__':
	print(expected_scores)



party_by_role       = {}
worker_by_role      = {}
PartyWorker_list    = []
eg_count            = 0
for role_num in range(num_participants):
	if role_num < num_parties:
		if role_num == 1:
			role_tmp = Party(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, norm_type, QueryWeights, k, startTime = start_time, expected_answer=expected_ids)
		else:
			role_tmp = Party(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, norm_type, startTime = start_time)
		if security_level == 'secure' and role_tmp.verticalMode != 'FullScan':
			role_tmp.set_pir_params(db_len, e_bit_len)
	else:

		if role_num == (num_participants - 1):
			if partition_scheme == 'horizontal':
				role_tmp = Worker(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, eg_worker_info[eg_count], startTime = start_time)
			elif partition_scheme == 'vertical':

				if security_level == 'secure':
					role_tmp = Worker(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, eg_worker_info[eg_count], pa01, startTime = start_time)
				elif security_level == 'nonsecure':
					role_tmp = Worker(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, startTime = start_time)
		else:
			if security_level == 'secure':
				role_tmp = Worker(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, eg_worker_info[eg_count], startTime = start_time)
			elif security_level == 'nonsecure':
				role_tmp = Worker(role_numbers[role_num], roles[role_num], partition_scheme, security_level, CE, startTime = start_time)
		eg_count += 1
	PartyWorker_list.append(role_tmp)
	if role_num < num_parties:
		party_by_role[role_num] = role_tmp
	else:
		worker_by_role[role_num] = role_tmp


db_row_nums = []
if partition_scheme == 'horizontal':
	dataset_tmp = pd.read_csv(file_path)
	num_rows_per_party  = math.floor(len(dataset_tmp) / num_parties)
	for party_num in range(num_parties):
		row_nums_tmp = list(range(party_num * num_rows_per_party, (party_num + 1) * num_rows_per_party))
		PartyWorker_list[party_num].ReadDataHorizontal(file_path, row_nums_tmp)
elif partition_scheme == 'vertical':
	for party_num in range(num_parties):
		PartyWorker_list[party_num].ReadDataVertical(file_path)


def TopK(PartyWorker):
	PartyWorker.ProcessLoop()

def TopK_dual(party_obj, worker_obj):
	threads = []
	if party_obj is not None:
		threads.append(Thread(target=TopK, args=(party_obj,), daemon=False))
	if worker_obj is not None:
		threads.append(Thread(target=TopK, args=(worker_obj,), daemon=False))
	for t in threads:
		t.start()
	for t in threads:
		t.join()

def TopK_manage(address, num_parties, num_workers, role):
	manager = get_ServerManager(address, num_parties, num_workers, role)
	server  = manager.get_server()
	print('\n\n\n\n\n\nManager online: Serving forever')
	server.serve_forever()


if __name__ == '__main__':






	jobs        = []

	dual_role_enabled = os.environ.get("FEDTOPK_DUAL_ROLE", "0") == "1"
	if dual_role_enabled:
		for binding in build_node_role_bindings(num_parties, num_workers, dual_role=True):
			party_obj = party_by_role.get(binding["party_role"])
			worker_obj = worker_by_role.get(binding["worker_role"])
			process = Process(target=TopK_dual, args=(party_obj, worker_obj))
			process.start()
			jobs.append(process)
	else:
		for i in range(num_participants):
			process = Process(target=TopK, args=(PartyWorker_list[i], ))
			process.start()
			jobs.append(process)

	if transport_kind == "manager":
		process = Process(target=TopK_manage, args=(allAddresses[-1], num_parties, num_workers, roles[-1], ))
		process.start()
		jobs.append(process)

	job_count = 0
	for proc in jobs:
		if job_count != (len(jobs) - 1):
			proc.join()
		job_count += 1


	if transport_kind == "manager" and len(jobs) > 0:
		jobs[-1].terminate()
	sys.exit()
	print("Exiting all child processess..\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n")
