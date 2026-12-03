






import os
from typing import Dict, List, Tuple


def parse_address_list(
    address_roots: List[str],
    num_parties: int,
    num_workers: int,
) -> Tuple[List[Tuple[str, int]], List[str]]:

























    if len(address_roots) == 0:
        raise ValueError("address_roots cannot be empty")

    def _parse_addr(addr: str, default_port: int) -> Tuple[str, int]:

        if ':' in addr:
            parts = addr.rsplit(':', 1)
            if len(parts) == 2 and parts[1].isdigit():
                return (parts[0], int(parts[1]))
        return (addr, default_port)

    first_addr = address_roots[0].lower()

    order_override = os.environ.get("FEDTOPK_ADDRESS_ORDER", "").strip().lower()
    if order_override in ("workers-first", "workers_first"):
        is_workers_first = True
    elif order_override in ("parties-first", "parties_first"):
        is_workers_first = False
    else:


        is_workers_first = 'worker' in first_addr or ':' in first_addr or 'party' not in first_addr


    num_participants = num_parties + num_workers + 1
    allAddresses = [None] * num_participants
    roles = [None] * num_participants

    if is_workers_first:




        for w_idx in range(num_workers):
            addr_idx = w_idx
            internal_role = num_parties + w_idx
            host, port = _parse_addr(address_roots[addr_idx], 2000)
            allAddresses[internal_role] = (host, port)


            if internal_role == num_parties:
                roles[internal_role] = 'moderator'
            else:
                roles[internal_role] = 'worker'


        for p_idx in range(num_parties):
            addr_idx = num_workers + p_idx
            internal_role = p_idx
            host, port = _parse_addr(address_roots[addr_idx], 2000)
            allAddresses[internal_role] = (host, port)


            if internal_role == 1:
                roles[internal_role] = 'query_originator'
            else:
                roles[internal_role] = 'party'


        manager_addr_idx = num_workers + num_parties
        manager_role = num_participants - 1

        if manager_addr_idx < len(address_roots):
            host, port = _parse_addr(address_roots[manager_addr_idx], 3999)
            allAddresses[manager_role] = (host, port)
            roles[manager_role] = 'manager'

    else:




        for p_idx in range(num_parties):
            addr_idx = p_idx
            internal_role = p_idx
            host, port = _parse_addr(address_roots[addr_idx], 2000)
            allAddresses[internal_role] = (host, port)

            if internal_role == 1:
                roles[internal_role] = 'query_originator'
            else:
                roles[internal_role] = 'party'


        for w_idx in range(num_workers):
            addr_idx = num_parties + w_idx
            internal_role = num_parties + w_idx
            host, port = _parse_addr(address_roots[addr_idx], 2000)
            allAddresses[internal_role] = (host, port)

            if internal_role == num_parties:
                roles[internal_role] = 'moderator'
            else:
                roles[internal_role] = 'worker'


        manager_addr_idx = num_parties + num_workers
        manager_role = num_participants - 1

        if manager_addr_idx < len(address_roots):
            host, port = _parse_addr(address_roots[manager_addr_idx], 3999)
            allAddresses[manager_role] = (host, port)
            roles[manager_role] = 'manager'


    if None in allAddresses:
        raise ValueError(f"Failed to map all addresses: {allAddresses}")
    if None in roles:
        raise ValueError(f"Failed to map all roles: {roles}")

    return allAddresses, roles


def build_node_role_bindings(
    num_parties: int,
    num_workers: int,
    dual_role: bool = False,
) -> List[Dict[str, int]]:







    participants = int(num_parties) + int(num_workers)
    if not dual_role:
        return [{"node_id": i, "party_role": i if i < num_parties else -1, "worker_role": i if i >= num_parties else -1} for i in range(participants)]


    pair_count = min(int(num_parties), int(num_workers))
    bindings: List[Dict[str, int]] = []
    node_id = 0
    for i in range(pair_count):
        bindings.append(
            {
                "node_id": node_id,
                "party_role": i,
                "worker_role": int(num_parties) + i,
            }
        )
        node_id += 1


    for i in range(pair_count, int(num_parties)):
        bindings.append({"node_id": node_id, "party_role": i, "worker_role": -1})
        node_id += 1
    for i in range(pair_count, int(num_workers)):
        bindings.append(
            {
                "node_id": node_id,
                "party_role": -1,
                "worker_role": int(num_parties) + i,
            }
        )
        node_id += 1

    return bindings


def debug_address_mapping(
    address_roots: List[str],
    allAddresses: List[Tuple[str, int]],
    roles: List[str],
    num_parties: int,
    num_workers: int,
) -> str:





    lines = []
    lines.append("=== Address Mapping Debug ===")
    lines.append(f"Input address_roots: {address_roots}")
    lines.append(f"num_parties={num_parties}, num_workers={num_workers}")
    lines.append("\nRole Number -> (Host, Port) [Role Name]:")

    for role_num in range(len(allAddresses)):
        host, port = allAddresses[role_num]
        role_name = roles[role_num]
        lines.append(f"  role {role_num:2d} -> ({host:20s}, {port:4d}) [{role_name}]")

    return "\n".join(lines)
