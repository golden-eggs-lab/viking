from typing import List


class RoundCoordinator:







    def __init__(self, comm_env):
        self.comm = comm_env

    def should_terminate(self, query_return: List) -> bool:
        return len(query_return) > 0

    def broadcast_continue(self) -> None:
        next_round = int(getattr(self.comm, "numRounds", 0)) + 1
        next_leader = int(self.comm.get_round_leader(round_id=next_round))
        if next_leader != int(self.comm.roleNumber):


            state_payload = {
                "round": next_round,
                "id_store": list(getattr(self.comm.ID_store, "sorted_list", [])),
                "id_set": list(getattr(self.comm, "ID_set", set())),
                "ta": getattr(self.comm, "TA", None),
            }
            self.comm.SendDirect(self.comm.roleNumber, next_leader, "LS", state_payload, num_senders=1)
            self.comm.calc_data_size([self.comm.roleNumber, "LS", state_payload])
        for p in range(self.comm.numberParties):
            self.comm.SendDirect(self.comm.roleNumber, p, "TR", [], num_senders=1)
            self.comm.calc_data_size([self.comm.roleNumber, "TR", []])



        for w in range(self.comm.numberParties, self.comm.numberParticipants):
            if int(w) == int(self.comm.roleNumber):
                continue
            self.comm.SendDirect(self.comm.roleNumber, w, "TR", [], num_senders=1)
            self.comm.calc_data_size([self.comm.roleNumber, "TR", []])

    def send_final(self, query_return_ids, security_level: str) -> None:
        if (
            security_level == "secure"
            and query_return_ids
            and isinstance(query_return_ids[0], (list, tuple))
        ):
            payload = self.comm.DecryptionMixnet(query_return_ids)
        else:
            payload = query_return_ids
        self.comm.SendData(self.comm.roleNumber, 0, "QR", payload, True, 1)
