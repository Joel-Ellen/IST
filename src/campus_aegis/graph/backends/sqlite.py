"""Transactional local graph persistence. Small deployments; no openCypher support."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode
from campus_aegis.platform.database import migrate


class SqliteGraphStore(InMemoryGraphStore):
    backend = "sqlite"

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        migrate(path, "graph", [[
            "CREATE TABLE IF NOT EXISTS nodes (label TEXT, id TEXT, payload TEXT NOT NULL, PRIMARY KEY(label,id))",
            "CREATE TABLE IF NOT EXISTS edges (id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
        ]])

    def _run(self, method, write, *args, **kwargs):
        with closing(sqlite3.connect(self.path, timeout=30)) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            view = InMemoryGraphStore()
            for (payload,) in db.execute("SELECT payload FROM nodes"):
                view.upsert_node(GraphNode.model_validate_json(payload))
            for (payload,) in db.execute("SELECT payload FROM edges"):
                view.upsert_edge(GraphEdge.model_validate_json(payload))
            result = getattr(view, method)(*args, **kwargs)
            if write:
                db.executemany("INSERT OR REPLACE INTO nodes VALUES (?, ?, ?)",
                               [(n.label.value, n.node_id, n.model_dump_json()) for n in view._nodes.values()])
                db.executemany("INSERT OR REPLACE INTO edges VALUES (?, ?)",
                               [(e.edge_id, e.model_dump_json()) for e in view._edges.values()])
            if method == "snapshot":
                result["backend"] = self.backend
            return result

    def upsert_node(self, *args, **kwargs):
        return self._run("upsert_node", True, *args, **kwargs)

    def upsert_edge(self, *args, **kwargs):
        return self._run("upsert_edge", True, *args, **kwargs)

    def close_active_edge(self, *args, **kwargs):
        return self._run("close_active_edge", True, *args, **kwargs)

    def get_node(self, *args, **kwargs):
        return self._run("get_node", False, *args, **kwargs)

    def find_nodes(self, *args, **kwargs):
        return self._run("find_nodes", False, *args, **kwargs)

    def iter_nodes(self, label=None, *, batch_size=500):
        """单次读取即可，切片复用内存视图的排序/分页逻辑（不再逐批重查数据库）。"""

        return self._run("iter_nodes", False, label, batch_size=batch_size)

    def iter_edges(self, *, batch_size=500):
        """单次读取即可，切片复用内存视图的排序/分页逻辑（避免按节点二次全量）。"""

        return self._run("iter_edges", False, batch_size=batch_size)

    def neighbors(self, *args, **kwargs):
        return self._run("neighbors", False, *args, **kwargs)

    def subgraph(self, *args, **kwargs):
        return self._run("subgraph", False, *args, **kwargs)

    def node_count(self, *args, **kwargs):
        return self._run("node_count", False, *args, **kwargs)

    def edge_count(self, *args, **kwargs):
        return self._run("edge_count", False, *args, **kwargs)

    def snapshot(self):
        return self._run("snapshot", False)
