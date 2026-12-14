"""The investigation must survive the process that ran it.

The evidence vault and the audit trail have always persisted. The graph and the claims did
not, so a restart lost what the platform believed and — worse — *why*: the supersession
history is what answers "what did we think in March, and what changed our minds?", and an
append-only store that evaporates is a store whose append-only-ness bought nothing.

These tests do the only thing that proves durability: write through one store, drop it, open
a second over the same directory, and interrogate the second. Nothing here asserts that a
journal file has lines in it — that would pass while the replay was broken.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest

from nemesis.core.claims import Claim, ClaimKind, DerivationKind, Statement
from nemesis.core.confidence import Opinion
from nemesis.core.entities import Entity, EntityType
from nemesis.core.ids import IdPrefix, new_id
from nemesis.core.relationships import PivotMethod, Relationship, RelationType
from nemesis.core.temporal import TemporalExtent, utcnow
from nemesis.graph.journal import (
    JournalBackedClaimStore,
    JournalBackedGraphStore,
    JournalError,
)
from nemesis.ports.storage import GraphQuery


def _extent() -> TemporalExtent:
    moment = utcnow()
    return TemporalExtent(
        known_from=moment,
        known_until=moment + timedelta(days=1),
        possible_from=moment - timedelta(days=1),
        possible_until=moment + timedelta(days=2),
    )


def _domain(name: str) -> Entity:
    return Entity(
        entity_id=new_id(IdPrefix.ENTITY),
        entity_type=EntityType.DOMAIN,
        natural_key=name,
        observed_form=name,
        extent=_extent(),
    )


def _edge(subject: Entity, obj: Entity) -> Relationship:
    return Relationship(
        edge_id=new_id(IdPrefix.EDGE),
        source_id=subject.entity_id,
        target_id=obj.entity_id,
        source_type=EntityType.DOMAIN,
        target_type=EntityType.DOMAIN,
        relation=RelationType.RESOLVES_TO,
        extent=_extent(),
        confidence=Opinion.from_evidence(supporting=4, contradicting=0),
        pivot_method=PivotMethod.SHARED_ATTRIBUTE,
    )


def _claim(text: str) -> Claim:
    return Claim.create(
        kind=ClaimKind.OBSERVATION,
        statement=Statement(
            subject="domain:glass-anvil.example",
            predicate="resolves_to",
            obj="ip:198.51.100.23",
            natural_language=text,
        ),
        derivation=DerivationKind.DIRECT_COLLECTION,
        asserted_by=new_id(IdPrefix.ACTOR),
        asserted_at=utcnow(),
        valid_extent=_extent(),
        # An observation must cite evidence — invariant 3, enforced by the model. The
        # fixture obeys it rather than reaching for a claim kind that would not.
        supported_by_evidence=(f"evd_sha256-{'a' * 64}",),
    )


# --- The graph ----------------------------------------------------------------


def test_legacy_tombstone_only_purges_the_history_before_it(tmp_path: Path) -> None:
    import json

    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        before = await graph.upsert_entity(_domain("old.example"))
        after = _domain("new.example").model_copy(update={"entity_id": before.entity_id})
        with graph.journal_path.open("a", encoding="utf-8") as journal:
            for row in (
                {"op": "erase", "payload": {"entity_id": before.entity_id}},
                {"op": "entity", "payload": after.model_dump(mode="json")},
            ):
                journal.write(json.dumps(row) + "\n")
        for _ in range(2):
            recovered = await JournalBackedGraphStore.open(tmp_path)
            assert recovered.entities() == (after,)
            assert "old.example" not in recovered.journal_path.read_text()

    asyncio.run(scenario())


def test_replay_keeps_sightings_separate(tmp_path: Path) -> None:
    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        entity = _domain("disjoint.example")
        moment = entity.extent.known_from
        for day in (0, 10, 3):
            sighting = TemporalExtent.at(moment + timedelta(days=day))
            await graph.upsert_entity(entity.model_copy(update={"extent": sighting}))
        reopened = await JournalBackedGraphStore.open(tmp_path)
        assert reopened.entities() == graph.entities()
        extent = reopened.entities()[0].extent
        assert extent.certainly_held_at(moment + timedelta(days=3))
        assert not extent.certainly_held_at(moment + timedelta(days=4))

    asyncio.run(scenario())


def test_stale_writer_cannot_erase_a_concurrent_update(tmp_path: Path) -> None:
    async def scenario() -> None:
        first = await JournalBackedGraphStore.open(tmp_path)
        original = await first.upsert_entity(_domain("existing.example"))
        stale = await JournalBackedGraphStore.open(tmp_path)
        latest = await first.upsert_entity(original.model_copy(update={"labels": ("updated",)}))
        with pytest.raises(JournalError, match="changed on disk"):
            await stale.erase_entity(original.entity_id, expected=original)
        assert not await first.erase_entity(original.entity_id, expected=original)
        assert (await JournalBackedGraphStore.open(tmp_path)).entities() == (latest,)

    asyncio.run(scenario())


def test_bad_revision_cannot_rewrite_the_correction_time(tmp_path: Path) -> None:
    import json

    async def scenario() -> None:
        store = await JournalBackedClaimStore.open(tmp_path)
        old = await store.record(_claim("original"))
        await store.supersede(old.claim_id, _claim("corrected"), reason="revision")
        records = [json.loads(line) for line in store.journal_path.read_text().splitlines()]
        records[-1]["payload"]["replacement"]["version"]["revision"] += 1
        store.journal_path.write_text("".join(json.dumps(row) + "\n" for row in records))
        with pytest.raises(JournalError, match="version"):
            await JournalBackedClaimStore.open(tmp_path)

    asyncio.run(scenario())


def test_a_graph_written_by_one_process_is_read_by_the_next(tmp_path: Path) -> None:
    """Written through one store, read through a second opened over the same directory."""

    async def scenario() -> None:
        first = await JournalBackedGraphStore.open(tmp_path)
        left, right = _domain("glass-anvil.example"), _domain("anvil-works.example")
        await first.upsert_entity(left)
        await first.upsert_entity(right)
        await first.add_relationship(_edge(left, right))

        second = await JournalBackedGraphStore.open(tmp_path)

        assert await second.entity_count() == 2
        assert await second.relationship_count() == 1
        recovered = await second.find_entity(EntityType.DOMAIN, "glass-anvil.example")
        assert recovered is not None and recovered.entity_id == left.entity_id

    asyncio.run(scenario())


def test_the_recovered_graph_answers_a_traversal_the_same_way(tmp_path: Path) -> None:
    """The point of replaying through the public API rather than a second implementation.

    A SQL rewrite of the traversal would be a second set of answers to the same question,
    and the two would diverge silently. Here the traversal is the one already under test, so
    what has to be checked is that the *state* it runs against came back whole.
    """

    async def scenario() -> None:
        first = await JournalBackedGraphStore.open(tmp_path)
        left, right = _domain("a.example"), _domain("b.example")
        await first.upsert_entity(left)
        await first.upsert_entity(right)
        await first.add_relationship(_edge(left, right))
        before = await first.neighbourhood(GraphQuery(entity_id=left.entity_id, max_depth=2))

        second = await JournalBackedGraphStore.open(tmp_path)
        after = await second.neighbourhood(GraphQuery(entity_id=left.entity_id, max_depth=2))

        assert {e.entity_id for e in after.entities} == {e.entity_id for e in before.entities}
        assert len(after.relationships) == len(before.relationships)

    asyncio.run(scenario())


# --- The claims, and the history that makes them worth keeping ------------------


def test_claims_and_their_supersession_history_both_survive(tmp_path: Path) -> None:
    """A journal recording only current versions would lose the interesting half.

    "What do we believe now?" is the easy question. "What did we believe in March, and what
    changed our minds?" is the one an append-only store exists to answer, and it is the one
    that disappears if supersession is persisted as a rewritten claim.
    """

    async def scenario() -> None:
        first = await JournalBackedClaimStore.open(tmp_path)
        original = await first.record(_claim("the cluster resolves to 198.51.100.23"))
        replacement = _claim("the cluster resolved to 198.51.100.23 until it moved")
        await first.supersede(
            original.claim_id, replacement, reason="the address changed on 2026-03-04"
        )

        second = await JournalBackedClaimStore.open(tmp_path)

        assert await second.get(replacement.claim_id) is not None
        assert second.supersession_reason(original.claim_id) == "the address changed on 2026-03-04"

    asyncio.run(scenario())


def test_replay_rejects_a_race_with_the_first_writer(tmp_path: Path) -> None:
    from nemesis._persistence import reader_lock, writer_lock

    journal = tmp_path / "legacy.jsonl"
    with pytest.raises(OSError, match="reopen"), reader_lock(journal), writer_lock(journal):
        pass


@pytest.mark.parametrize("with_lock", [True, False])
def test_read_only_snapshot_replays_without_write_access(tmp_path: Path, with_lock: bool) -> None:
    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        entity = await graph.upsert_entity(_domain("archived.example"))
        snapshot = tmp_path / "snapshot"
        snapshot.mkdir()
        journal = snapshot / graph.journal_path.name
        journal.write_bytes(graph.journal_path.read_bytes())
        journal.chmod(0o444)
        lock = journal.with_name(journal.name + ".lock")
        if with_lock:
            lock.touch(mode=0o444)
        snapshot.chmod(0o555)
        try:
            recovered = await JournalBackedGraphStore.open(snapshot)
            assert recovered.entities() == (entity,)
            assert lock.exists() == with_lock
        finally:
            snapshot.chmod(0o755)
            journal.chmod(0o644)
            if with_lock:
                lock.chmod(0o644)

    asyncio.run(scenario())


def test_an_empty_directory_opens_as_an_empty_store(tmp_path: Path) -> None:
    """First run must not be a special case a deployment has to know about."""

    async def scenario() -> None:
        assert await (await JournalBackedGraphStore.open(tmp_path)).entity_count() == 0
        assert (await JournalBackedClaimStore.open(tmp_path)).claims() == ()

    asyncio.run(scenario())


# --- Failing closed -------------------------------------------------------------


def test_an_unreadable_journal_line_refuses_to_open(tmp_path: Path) -> None:
    """A store that skipped a line it could not read would come up believing something
    *narrower* than what was recorded, and would look perfectly healthy doing it.

    A graph missing one edge answers "why do you think these are connected?" with a smaller
    answer and no error — which is worse than refusing to start.
    """

    async def scenario() -> None:
        store = await JournalBackedGraphStore.open(tmp_path)
        await store.upsert_entity(_domain("glass-anvil.example"))

        journal = store.journal_path
        journal.write_text(journal.read_text() + "{not json at all\n")

        with pytest.raises(JournalError, match="not readable JSON"):
            await JournalBackedGraphStore.open(tmp_path)

    asyncio.run(scenario())


def test_a_line_that_would_replay_into_an_invalid_record_refuses_to_open(
    tmp_path: Path,
) -> None:
    """Replay goes through the same validators a live write does.

    So a journal cannot bring a store up in a state it could never have reached — which is
    the property that makes replaying through the public API worth the async signature.
    """

    async def scenario() -> None:
        store = await JournalBackedGraphStore.open(tmp_path)
        await store.upsert_entity(_domain("glass-anvil.example"))

        journal = store.journal_path
        journal.write_text(
            journal.read_text() + '{"op": "entity", "payload": {"entity_id": "nope"}}\n'
        )

        with pytest.raises(JournalError, match="does not replay into a valid record"):
            await JournalBackedGraphStore.open(tmp_path)

    asyncio.run(scenario())


def test_an_unknown_operation_refuses_to_open(tmp_path: Path) -> None:
    """A journal written by a newer build is not something to guess at."""

    async def scenario() -> None:
        store = await JournalBackedGraphStore.open(tmp_path)
        await store.upsert_entity(_domain("glass-anvil.example"))
        store.journal_path.write_text(
            store.journal_path.read_text() + '{"op": "teleport", "payload": {}}\n'
        )

        with pytest.raises(JournalError, match="unknown op"):
            await JournalBackedGraphStore.open(tmp_path)

    asyncio.run(scenario())


def test_replaying_does_not_double_the_journal(tmp_path: Path) -> None:
    """Opening a store must not rewrite its own history.

    Without the replay guard every open would append everything it just read, and the file
    would double on each restart — durability that destroys itself on the fourth deploy.
    """

    async def scenario() -> None:
        first = await JournalBackedGraphStore.open(tmp_path)
        await first.upsert_entity(_domain("glass-anvil.example"))
        lines = len(first.journal_path.read_text().splitlines())

        await JournalBackedGraphStore.open(tmp_path)
        await JournalBackedGraphStore.open(tmp_path)

        assert len(first.journal_path.read_text().splitlines()) == lines

    asyncio.run(scenario())


def test_an_edge_recorded_against_a_pre_merge_id_still_replays(tmp_path: Path) -> None:
    """The journal records the call, not the outcome — and the first version did not.

    `upsert_entity` merges a new record into an existing one under the existing id, and
    registers the pre-merge id in an alias map so an edge recorded against it is not
    orphaned. That map is built by the *sequence of calls*. Journalling merged results
    replayed a graph in which those aliases never existed, and every edge naming a pre-merge
    id refused to load — which the end-to-end run caught, because the real scenario does
    exactly this and a hand-written fixture did not.
    """

    async def scenario() -> None:
        first = await JournalBackedGraphStore.open(tmp_path)
        original = _domain("glass-anvil.example")
        await first.upsert_entity(original)

        # The same thing, seen again by another collector under a fresh identifier.
        second_sighting = original.model_copy(update={"entity_id": new_id(IdPrefix.ENTITY)})
        await first.upsert_entity(second_sighting)

        other = _domain("anvil-works.example")
        await first.upsert_entity(other)
        # Recorded against the pre-merge identifier, which is what a collector holds.
        edge = _edge(second_sighting, other)
        await first.add_relationship(edge)

        reopened = await JournalBackedGraphStore.open(tmp_path)
        assert await reopened.relationship_count() == 1
        assert await reopened.entity_count() == 2

    asyncio.run(scenario())


def test_correction_dates_survive_restarts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def scenario() -> None:
        store = await JournalBackedClaimStore.open(tmp_path)
        first = await store.record(_claim("first"))
        second = await store.supersede(first.claim_id, _claim("second"), reason="revised")
        await store.supersede(second.claim_id, _claim("third"), reason="corrected")
        later = utcnow() + timedelta(days=10)
        monkeypatch.setattr("nemesis.graph.memory.utcnow", lambda: later)
        for _ in range(2):
            recovered = await JournalBackedClaimStore.open(tmp_path)
            assert recovered.claims() == store.claims()

    asyncio.run(scenario())


def test_edge_id_cannot_move_to_new_endpoints(tmp_path: Path) -> None:
    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        a, b, c, d = [_domain(f"{letter}.example") for letter in "abcd"]
        for entity in (a, b, c, d):
            await graph.upsert_entity(entity)
        edge = await graph.add_relationship(_edge(a, b))
        assert await graph.add_relationship(edge) == edge
        with pytest.raises(ValueError, match="endpoint"):
            await graph.add_relationship(_edge(c, d).model_copy(update={"edge_id": edge.edge_id}))
        for store in (graph, await JournalBackedGraphStore.open(tmp_path)):
            result = await store.neighbourhood(GraphQuery(entity_id=a.entity_id))
            assert {e.entity_id for e in result.entities} == {a.entity_id, b.entity_id}
            assert not await store.explain_connection(a.entity_id, c.entity_id)
            assert await store.relationship_count() == 1

    asyncio.run(scenario())


def test_failed_mutations_are_invisible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("out of space")

    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        claims = await JournalBackedClaimStore.open(tmp_path)
        a = await graph.upsert_entity(_domain("a.example"))
        b = await graph.upsert_entity(_domain("b.example"))
        edge = _edge(a, b)
        first, second = await claims.record(_claim("first")), _claim("second")
        c = _domain("c.example")
        with monkeypatch.context() as patch:
            patch.setattr("nemesis.graph.journal._append", fail)
            with pytest.raises(OSError):
                await graph.upsert_entity(c)
            with pytest.raises(OSError):
                await graph.add_relationship(edge)
            with pytest.raises(OSError):
                await claims.record(second)
            with pytest.raises(OSError):
                await claims.supersede(first.claim_id, second, reason="revised")
        recovered = await JournalBackedGraphStore.open(tmp_path)
        assert graph.entities() == recovered.entities() == (a, b)
        assert graph.relationships() == recovered.relationships() == ()
        assert (
            claims.claims() == (await JournalBackedClaimStore.open(tmp_path)).claims() == (first,)
        )
        assert claims.supersession_reason(first.claim_id) is None
        await graph.upsert_entity(c)
        await graph.add_relationship(edge)
        await claims.supersede(first.claim_id, second, reason="revised")
        assert (await JournalBackedClaimStore.open(tmp_path)).claims() == claims.claims()

    asyncio.run(scenario())


def test_failed_sync_preserves_the_old_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fd: int) -> None:
        raise OSError("sync failed")

    async def scenario() -> None:
        graph = await JournalBackedGraphStore.open(tmp_path)
        saved = await graph.upsert_entity(_domain("saved.example"))
        original = graph.journal_path.read_bytes()
        with monkeypatch.context() as patch:
            patch.setattr("os.fsync", fail)
            with pytest.raises(OSError):
                await graph.upsert_entity(_domain("new.example"))
            with pytest.raises(OSError):
                await graph.erase_entity(saved.entity_id)
        assert graph.journal_path.read_bytes() == original
        assert not list(tmp_path.glob(".graph-*"))
        assert graph.entities() == (saved,)
        assert (await JournalBackedGraphStore.open(tmp_path)).entities() == (saved,)

    asyncio.run(scenario())
