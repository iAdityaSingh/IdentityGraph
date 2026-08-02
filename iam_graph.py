"""
Builds a directed access graph from the org data (users -> groups ->
roles -> critical access) and finds attack paths to critical targets,
the same conceptual approach BloodHound uses for Active Directory,
generalized here to also cover SAP-style role access.
"""

import json
import networkx as nx


CRITICAL_TARGETS = {"group:domain_admins", "sap_auth:SAP_ALL"}


def build_graph_from_data(data: dict) -> nx.DiGraph:
    g = nx.DiGraph()
    for entity in data["entities"]:
        g.add_node(entity["id"], **entity)
    for edge in data["edges"]:
        g.add_edge(edge["from"], edge["to"], relation=edge["relation"])
    return g


def load_graph(json_path: str) -> nx.DiGraph:
    with open(json_path) as f:
        data = json.load(f)
    return build_graph_from_data(data)


def find_attack_paths(g: nx.DiGraph) -> list:
    """
    Finds all simple paths from any 'user' node to any critical target node.
    Returns a list of dicts: {user, target, path, relations}
    """
    users = [n for n, d in g.nodes(data=True) if d.get("type") == "user"]
    results = []

    for user in users:
        for target in CRITICAL_TARGETS:
            if target not in g:
                continue
            for path in nx.all_simple_paths(g, source=user, target=target, cutoff=6):
                relations = [
                    g.edges[path[i], path[i + 1]]["relation"]
                    for i in range(len(path) - 1)
                ]
                results.append(
                    {
                        "user": user,
                        "target": target,
                        "path": path,
                        "relations": relations,
                        "hops": len(path) - 1,
                    }
                )
    return results


def get_user_direct_access(g: nx.DiGraph) -> dict:
    """
    Returns { user_id: set(directly-held role/permission node ids) }
    Used for SoD conflict checking (direct role assignments only).
    """
    user_access = {}
    for n, d in g.nodes(data=True):
        if d.get("type") != "user":
            continue
        held = {
            target
            for _, target, edata in g.out_edges(n, data=True)
            if edata["relation"] == "has_role"
        }
        user_access[n] = held
    return user_access
