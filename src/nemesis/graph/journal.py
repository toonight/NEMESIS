"""Durability for the graph and the claim store, without a second implementation of either.

The investigation itself has lived in dictionaries. The evidence vault and the audit trail
have always persisted; the graph and the claims did not, so a restart lost what the platform
believed and why — including the supersession history that answers "what did we think in
March?", which is the whole point of keeping beliefs append-only.

**Why a journal rather than a schema.** The obvious move is a SQLite table per entity type
and a SQL rewrite of the traversal. The traversal is the subtlest code in this repository:
bitemporal filtering, a confidence floor applied *at* traversal time so a weak edge cannot be
laundered by distance, and shared-infrastructure exclusion so a hop through a CDN address
does not return most of the internet. A second implementation of that is a second set of
answers to the same question, and the two would diverge silently — which is exactly the class
of defect the last several reviews kept finding.

So this persists the *mutations* and replays them, and the traversal stays the one that is
already tested. Erasure compacts the journal. Other writes append. What that buys is
durability and restart recovery. What it does not buy is scale or query performance, and the
label says `IMPLEMENTED (durable)` rather than anything about a production datastore: replay
is linear in history, and a deployment that outgrows that needs a real database and the SQL
rewrite this defers.

**Failing closed.** A journal line that does not parse, or that replays into a rejected
state, aborts the load. A store that silently skipped a line it could not read would come up
believing something *narrower* than what was recorded, and would look perfectly healthy doing
it — a graph missing one edge answers "why do you think these are connected?" with a smaller
answer and no error, which is worse than refusing to start.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Final

from nemesis._persistence import reader_lock, sync_parent, writer_lock
from nemesis.core.claims import Claim
from nemesis.core.entities import Entity
from nemesis.core.relationships import Relationship
from nemesis.graph.memory import InMemoryClaimStore, InMemoryGraphStore

GRAPH_JOURNAL: Final = "graph.jsonl"
CLAIM_JOURNAL: Final = "claims.jsonl"

OP_ENTITY: Final = "entity"
OP_RELATIONSHIP: Final = "relationship"
OP_CLAIM: Final = "claim"
OP_SUPERSEDE: Final = "supersede"
OP_ERASE: Final = "erase"
"""Value-free tombstone retained after physical removal from the live journal."""


class JournalError(RuntimeError):
    """The journal could not be read, or replayed into a state the model accepts."""


def _append(path: Path, op: str, payload: dict[str, Any]) -> None:
    """Append a validated mutation under the writer lock, rolling back failed writes."""
    data = _encode({"op": op, "payload": payload})
    with path.open("a+b", buffering=0) as handle:
        start = handle.seek(0, os.SEEK_END)
        if start:
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                data = b"\n" + data
        try:
            if handle.write(data) != len(data):
                raise OSError("short journal write")
            os.fsync(handle.fileno())
            if not start:
                sync_parent(path)
        except OSError:
            handle.truncate(start)
            os.fsync(handle.fileno())
            raise


def _encode(record: dict[str, Any]) -> bytes:
    return (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")


def _stamp(path: Path) -> tuple[int, int] | None:
    """Appends change length. Atomic compaction changes file identity."""
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_ino, info.st_size


class _Journal:
    """Fence stale writers, including a second graph opened before a retention sweep."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._expected: tuple[int, int] | None = None

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with reader_lock(self.path):
            self._expected = _stamp(self.path)
            return _lines(self.path)

    def checked_records(self) -> list[dict[str, Any]]:
        with writer_lock(self.path):
            self._check()
            return _lines(self.path)

    def _check(self) -> None:
        if _stamp(self.path) != self._expected:
            raise JournalError(f"{self.path} changed on disk; reopen before writing")

    def append(self, op: str, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with writer_lock(self.path):
            self._check()
            try:
                _append(self.path, op, payload)
            except OSError:
                # A rolled-back first write may have created an empty journal.
                if self._expected is None and self.path.exists() and not self.path.stat().st_size:
                    self._expected = _stamp(self.path)
                raise
            self._expected = _stamp(self.path)

    def replace(self, records: list[dict[str, Any]]) -> None:
        """Commit a purge with a same-directory rename. Never copy old bytes to a backup."""
        with writer_lock(self.path):
            self._check()
            temporary: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    dir=self.path.parent, prefix=".graph-", delete=False
                ) as handle:
                    temporary = Path(handle.name)
                    for record in records:
                        handle.write(_encode(record))
                    handle.flush()
                    os.fsync(handle.fileno())
                temporary.replace(self.path)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            self._expected = _stamp(self.path)


def _without(records: list[dict[str, Any]], aliases: set[str]) -> list[dict[str, Any]]:
    """Retain every unrelated operation in order, including earlier tombstones."""
    kept = []
    for record in records:
        payload = record["payload"]
        if record["op"] == OP_ENTITY and payload["entity_id"] in aliases:
            continue
        if record["op"] == OP_RELATIONSHIP and (
            payload["source_id"] in aliases or payload["target_id"] in aliases
        ):
            continue
        kept.append(record)
    return kept


def _lines(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise JournalError(
                f"{path}:{number} is not readable JSON ({exc}). Refusing to start on a "
                "partial history: a store that skipped this line would come up believing "
                "something narrower than what was recorded, and would look healthy doing it."
            ) from exc
        records.append(record)
    return records


class JournalBackedGraphStore(InMemoryGraphStore):
    """The graph, with every mutation written down and replayed on open.

    Traversal, temporal filtering and explanations use the in-memory implementation.
    Replay runs the same domain validators as live writes with persistence disabled.
    Only valid legacy erasures can trigger compaction on open.
    """

    def __init__(self, root: Path | str) -> None:
        super().__init__()
        self._journal = _Journal(Path(root) / GRAPH_JOURNAL)
        self._replaying = False

    @classmethod
    async def open(cls, root: Path | str) -> JournalBackedGraphStore:
        """Replay first. Compact legacy erasures only after validating the entire journal."""
        store = cls(root)
        store._replaying = True
        records = store._journal.read()
        retained: list[dict[str, Any]] = []
        for number, record in enumerate(records, start=1):
            try:
                payload = record["payload"]
                if record["op"] == OP_ENTITY:
                    await store.upsert_entity(Entity.model_validate(payload))
                elif record["op"] == OP_RELATIONSHIP:
                    await store.add_relationship(Relationship.model_validate(payload))
                elif record["op"] == OP_ERASE:
                    key = payload["entity_id"]
                    if not isinstance(key, str):
                        raise ValueError("invalid erasure identifier")
                    # Legacy journals appended a tombstone without purging earlier
                    # observations. Remove only that prefix, preserving later re-use.
                    current = await store.get_entity(key)
                    if current is not None:
                        retained = _without(retained, store._aliases(current.entity_id))
                        await store.erase_entity(key)
                else:
                    raise JournalError(
                        f"{store.journal_path}:{number}: unknown op {record['op']!r}"
                    )
            except (KeyError, TypeError, ValueError) as exc:
                raise JournalError(
                    f"{store.journal_path}:{number} does not replay into a valid record: {exc}"
                ) from exc
            retained.append(record)
        if len(retained) != len(records):
            store._journal.replace(retained)
            sync_parent(store.journal_path)
        store._replaying = False
        return store

    @property
    def journal_path(self) -> Path:
        return self._journal.path

    def _persist_entity(self, entity: Entity) -> None:
        # Persist the input, not the merged result. Replay needs each pre-merge alias.
        if not self._replaying:
            self._journal.append(OP_ENTITY, entity.model_dump(mode="json"))

    def _persist_relationship(self, relationship: Relationship) -> None:
        if not self._replaying:
            self._journal.append(OP_RELATIONSHIP, relationship.model_dump(mode="json"))

    def _persist_erasure(self, canonical: str, aliases: set[str]) -> None:
        if not self._replaying:
            retained = _without(self._journal.checked_records(), aliases)
            retained.append({"op": OP_ERASE, "payload": {"entity_id": canonical}})
            self._journal.replace(retained)

    async def erase_entity(self, entity_id: str, *, expected: Entity | None = None) -> bool:
        erased = await super().erase_entity(entity_id, expected=expected)
        if erased and not self._replaying:
            # Rename is the commit point. Even if directory sync fails, the visible
            # file and in-memory state must already agree.
            sync_parent(self.journal_path)
        return erased


class JournalBackedClaimStore(InMemoryClaimStore):
    """The claim store, append-only on disk as well as in memory.

    Supersession is journalled as its own operation rather than as a rewritten claim, because
    "this belief replaced that one, for this reason" is the fact the store exists to keep. A
    journal recording only current versions would answer "what do we believe now?" and lose
    "what did we believe in March, and why did that change?".
    """

    def __init__(self, root: Path | str) -> None:
        super().__init__()
        self._journal = _Journal(Path(root) / CLAIM_JOURNAL)
        self._replaying = False

    @classmethod
    async def open(cls, root: Path | str) -> JournalBackedClaimStore:
        store = cls(root)
        store._replaying = True
        for number, record in enumerate(store._journal.read(), start=1):
            try:
                payload = record["payload"]
                if record["op"] == OP_CLAIM:
                    await store.record(Claim.model_validate(payload))
                elif record["op"] == OP_SUPERSEDE:
                    if not isinstance(payload["reason"], str):
                        raise ValueError("invalid correction reason")
                    store._supersede(
                        payload["claim_id"],
                        Claim.model_validate(payload["replacement"]),
                        reason=payload["reason"],
                        replay=True,
                    )
                else:
                    raise JournalError(
                        f"{store.journal_path}:{number}: unknown op {record['op']!r}"
                    )
            except (KeyError, TypeError, ValueError) as exc:
                raise JournalError(
                    f"{store.journal_path}:{number} does not replay into a valid record: {exc}"
                ) from exc
        store._replaying = False
        return store

    @property
    def journal_path(self) -> Path:
        return self._journal.path

    def _persist_claim(self, claim: Claim) -> None:
        if not self._replaying:
            self._journal.append(OP_CLAIM, claim.model_dump(mode="json"))

    def _persist_correction(self, claim_id: str, replacement: Claim, reason: str) -> None:
        self._journal.append(
            OP_SUPERSEDE,
            {
                "claim_id": claim_id,
                "replacement": replacement.model_dump(mode="json"),
                "reason": reason,
            },
        )
