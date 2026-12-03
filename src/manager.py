from multiprocessing.managers import SyncManager, DictProxy
from multiprocessing import Process, Barrier, Event, Lock, Queue
import multiprocessing as mp
import time
import sys




class _QueueWrapper:
	def __init__(self, q):
		self._q = q
	def put(self, item, block=True, timeout=None):
		return self._q.put(item, block, timeout)
	def get(self, block=True, timeout=None):
		return self._q.get(block, timeout)
	def empty(self):
		return self._q.empty()
	def qsize(self):

		try:
			return self._q.qsize()
		except Exception:
			return -1

class ServerManager(SyncManager):
	def __init__(self, address, authkey=None):
		super().__init__(address, authkey)


def get_ServerManager(address, num_parties, num_workers, role):
	if role == 'manager':

		num_participants = num_parties + num_workers
		print('num_participants: ' + str(num_participants))
		print('Manager initializing barrier0 with ' + str(num_participants) + ' participants')
		print('Manager initializing barrier1 with ' + str(num_participants - (num_workers - 1)) + ' parties + moderator')
		print('Manager initializing barrier2 with ' + str(num_parties) + ' parties')
		barrier0    = Barrier(num_participants)
		barrier1    = Barrier(num_participants - (num_workers - 1))
		barrier2    = Barrier(num_parties)
		event       = Event()
		lock 		= Lock()


		def get_barrier0(): return barrier0
		def get_barrier1(): return barrier1
		def get_barrier2(): return barrier2
		def get_lock_obj(): return lock
		def get_event_obj(): return event

		ServerManager.register('wait0', callable=get_barrier0)
		ServerManager.register('wait1', callable=get_barrier1)
		ServerManager.register('wait2', callable=get_barrier2)
		ServerManager.register('get_lock', callable=get_lock_obj)
		ServerManager.register('set', callable=get_event_obj)


		queue_list = [Queue() for _ in range(num_participants)]


		queue_wrappers = [_QueueWrapper(q) for q in queue_list]


		def create_queue_getter(index):
			wrapper = queue_wrappers[index]
			def get_queue():
				return wrapper
			return get_queue


		for i in range(num_participants):
			ServerManager.register(f'get_q{i}', callable=create_queue_getter(i))


		queues_dict = {str(i): i for i in range(num_participants)}
		def get_queues_dict():
			return queues_dict
		ServerManager.register('get_queues', callable=get_queues_dict, proxytype=DictProxy)











































































	else:
		num_participants = num_parties + num_workers

		ServerManager.register('wait0')
		ServerManager.register('wait1')
		ServerManager.register('wait2')
		ServerManager.register('get_lock')
		ServerManager.register('set')

		ServerManager.register('get_queues')

		for i in range(num_participants):
			ServerManager.register(f'get_q{i}')












	server_manager = ServerManager(address, authkey=b'abracadabra')



















	return server_manager


if __name__ == '__main__':

	start_time = time.time()

	try:




		num_parties      = int(sys.argv[1])
		num_workers      = int(sys.argv[2])


		role_number      = int(sys.argv[3])
		print('Manager set using inputs...')
	except:
		print('Manager using default inputs...')



		num_parties      = 3
		num_workers      = 3


		role_number      = 7


	num_participants    = num_parties + num_workers
	role_numbers        = list(range(num_participants))


	allAddresses    = []
	roles           = []
	address_root    = 'localhost'
	party_root      = 2000
	worker_root     = 3000
	manager_root    = 4000

	for part in role_numbers:
		if part < num_parties:
			add_tmp = (address_root, party_root + part)
			if part == 1:
				role_tmp = 'query_originator'
			else:
				role_tmp = 'party'
		else:
			add_tmp = (address_root, worker_root + (part - num_parties))
			if part == num_parties:
				role_tmp = 'moderator'
			else:
				role_tmp = 'worker'
		allAddresses.append(add_tmp)
		roles.append(role_tmp)


	add_tmp = (address_root, manager_root + (part - num_participants))
	role_tmp = 'manager'
	allAddresses.append(add_tmp)
	roles.append(role_tmp)

	def TopK_manage(address, num_parties, num_workers, role):
		manager = get_ServerManager(address, num_parties, num_workers, role)
		server  = manager.get_server()
		print('\n\n\n\n\n\nManager online: Serving forever')
		server.serve_forever()


	process = Process(target=TopK_manage, args=(allAddresses[-1], num_parties, num_workers, roles[-1], ))
	process.start()
