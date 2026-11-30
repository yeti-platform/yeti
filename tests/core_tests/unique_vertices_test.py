import logging
import os
import unittest

os.environ.setdefault("YETI_TESTING", "1")

from arango.exceptions import IndexCreateError  # noqa: E402

from core import database_arango, errors  # noqa: E402
from core.migrations import arangodb  # noqa: E402
from core.schemas import roles, user  # noqa: E402
from core.schemas.agent_persona import AgentPersona  # noqa: E402
from core.schemas.task import ExportTask  # noqa: E402

UNIQUE = database_arango.ArangoDatabase.UNIQUE_VERTEX_INDEXES


def unique_index(collection: str) -> dict | None:
    name, _ = UNIQUE[collection]
    for index in database_arango.db.db.collection(collection).indexes():
        if index.get("name") == name:
            return index
    return None


def drop_unique_index(collection: str) -> None:
    index = unique_index(collection)
    if index:
        database_arango.db.db.collection(collection).delete_index(index["id"])


class UniqueVertexTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        self.addCleanup(self.restore_indexes)
        self.user = user.User(username="alice").save()

    def restore_indexes(self) -> None:
        for collection in UNIQUE:
            database_arango.db.db.collection(collection).truncate()
        database_arango.db.ensure_unique_vertex_indexes(strict=True)

    def test_connect_creates_unique_name_indexes(self) -> None:
        for collection, (_, fields) in UNIQUE.items():
            index = unique_index(collection)
            assert index is not None, f"no unique index on {collection}"
            self.assertTrue(index["unique"])
            self.assertEqual(index["fields"], fields)

    def test_save_no_upsert_raises_on_duplicate_name(self) -> None:
        ExportTask(name="DailyExport", template_name="FakeTemplate").save(upsert=False)
        with self.assertRaises(errors.ObjectExistsError):
            ExportTask(name="DailyExport", template_name="FakeTemplate").save(
                upsert=False
            )

        AgentPersona(
            name="analyst",
            instruction="Standing instructions for the analyst persona.",
        ).save(upsert=False)
        with self.assertRaises(errors.ObjectExistsError):
            AgentPersona(
                name="analyst",
                instruction="Conflicting instructions for the analyst persona.",
            ).save(upsert=False)

    def test_existing_duplicates_warn_on_connect_and_fail_strictly(self) -> None:
        drop_unique_index("tasks")
        dup = {"name": "LeftoverExport", "type": "export", "template_name": "t"}
        database_arango.db.db.collection("tasks").insert_many([dup, dup])

        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)
        with self.assertLogs(level=logging.WARNING) as logs:
            database_arango.db.ensure_unique_vertex_indexes(strict=False)
        self.assertIn("migrate-arangodb", "\n".join(logs.output))
        self.assertIsNone(unique_index("tasks"))

        with self.assertRaises(IndexCreateError):
            database_arango.db.ensure_unique_vertex_indexes(strict=True)

    def test_migration_5_dedupes_rows_cleans_edges_and_adds_indexes(self) -> None:
        for collection in UNIQUE:
            drop_unique_index(collection)

        database_arango.db.db.collection("tasks").insert_many(
            [
                {
                    "name": "RandomExport",
                    "type": "export",
                    "template_name": "old",
                    "last_run": "2026-01-01T00:00:00+00:00",
                },
                {
                    "name": "RandomExport",
                    "type": "export",
                    "template_name": "newest",
                    "last_run": "2026-05-01T00:00:00+00:00",
                },
                {
                    "name": "OtherExport",
                    "type": "export",
                    "template_name": "keep",
                    "last_run": None,
                },
            ]
        )

        inserted_personas = database_arango.db.db.collection(
            "agent_personas"
        ).insert_many(
            [
                {
                    "name": "triage",
                    "instruction": "older instruction set long enough",
                    "created": "2026-01-01T00:00:00+00:00",
                    "modified": "2026-01-01T00:00:00+00:00",
                },
                {
                    "name": "triage",
                    "instruction": "newer instruction set long enough",
                    "created": "2026-01-02T00:00:00+00:00",
                    "modified": "2026-06-01T00:00:00+00:00",
                },
            ],
            return_new=True,
        )
        old_persona_id = inserted_personas[0]["new"]["_id"]
        new_persona_id = inserted_personas[1]["new"]["_id"]
        database_arango.db.db.collection("acls").insert_many(
            [
                {
                    "_from": self.user.extended_id,
                    "_to": old_persona_id,
                    "source": self.user.extended_id,
                    "target": old_persona_id,
                    "role": int(roles.Role.OWNER),
                },
                {
                    "_from": self.user.extended_id,
                    "_to": new_persona_id,
                    "source": self.user.extended_id,
                    "target": new_persona_id,
                    "role": int(roles.Role.OWNER),
                },
            ]
        )

        arangodb.migration_5()

        tasks = {t["name"]: t for t in database_arango.db.db.collection("tasks").all()}
        self.assertEqual(sorted(tasks), ["OtherExport", "RandomExport"])
        self.assertEqual(tasks["RandomExport"]["template_name"], "newest")

        personas = list(database_arango.db.db.collection("agent_personas").all())
        self.assertEqual(len(personas), 1)
        self.assertEqual(
            personas[0]["instruction"], "newer instruction set long enough"
        )

        acl_targets = [e["_to"] for e in database_arango.db.db.collection("acls").all()]
        self.assertEqual(acl_targets, [new_persona_id])

        for collection in UNIQUE:
            self.assertIsNotNone(unique_index(collection), collection)
