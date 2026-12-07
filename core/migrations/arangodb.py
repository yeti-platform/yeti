import collections
import datetime
import logging
import time

import tqdm

from core.database_arango import (
    ASYNC_JOB_WAIT_TIME,
    ArangoDatabase,
    _wait_for_async_job,
)
from core.migrations import migration


class ArangoMigrationManager(migration.MigrationManager):
    DB_TYPE = "arangodb"

    def connect_to_db(self):
        self.db = ArangoDatabase()
        self.db.connect(check_db_sync=False)

        system_coll = self.db.collection("system")
        job = system_coll.all()
        while job.status() != "done":
            time.sleep(ASYNC_JOB_WAIT_TIME)
        migrations = list(job.result())
        if not migrations:
            job = system_coll.insert(
                {"db_version": 0, "db_type": self.DB_TYPE},
            )
            while job.status() != "done":
                time.sleep(ASYNC_JOB_WAIT_TIME)

            job = system_coll.all()
            while job.status() != "done":
                time.sleep(ASYNC_JOB_WAIT_TIME)
            migrations = list(job.result())

        db_version = migrations[0]["db_version"]
        db_type = migrations[0]["db_type"]

        self.db_version = db_version
        self.db_type = db_type

    def update_db_version(self, version: int):
        _wait_for_async_job(
            self.db.collection("system").update_match(
                {"db_version": self.db_version, "db_type": self.DB_TYPE},
                {"db_version": version},
            )
        )
        self.db_version = version


def migration_0():
    pass


def migration_1():
    from core.schemas import observable

    total_observables = observable.Observable.count()
    logging.info(f"Migrating {total_observables} observables. This may take a while...")
    with tqdm.tqdm(total=total_observables, desc="Migrating observables") as pbar:
        for obs in observable.Observable.list():
            obs.save()
            pbar.update(1)


def migration_2():
    from core.schemas import dfiq, entity, indicator, observable, rbac, roles, user

    OBJECT_TYPES = [
        entity.Entity,
        indicator.Indicator,
        dfiq.DFIQBase,
        observable.Observable,
    ]

    all_users = rbac.Group(
        name="All users", description="Default group for all users"
    ).save()
    admins = rbac.Group(
        name="Admins", description="Default group for all admins"
    ).save()
    for db_user in user.User.list():
        if db_user.admin:
            db_user.link_to_acl(all_users, roles.Role.OWNER, publish=False)
            db_user.link_to_acl(admins, roles.Role.OWNER, publish=False)
        else:
            db_user.link_to_acl(all_users, roles.Role.READER, publish=False)
        # User schema updated
        db_user.save()

    for ObjectType in OBJECT_TYPES:
        total_objects = ObjectType.count()
        logging.info(
            f"Updating ACLs for {total_objects} {ObjectType.__name__}. This may take a while..."
        )
        with tqdm.tqdm(
            total=total_objects, desc=f"Updating ACLs for {ObjectType.__name__}"
        ) as pbar:
            for obj in ObjectType.list():
                all_users.link_to_acl(obj, roles.Role.WRITER, publish=False)
                admins.link_to_acl(obj, roles.Role.OWNER, publish=False)
                pbar.update(1)


def migration_3():
    from core.schemas import dfiq, entity, indicator, model, observable, tag

    OBJECT_TYPES = {
        "entities": entity.Entity,
        "indicators": indicator.Indicator,
        "observables": observable.Observable,
    }

    db = ArangoDatabase()
    db.connect(check_db_sync=False)
    job = db.collection("tagged").all()
    while job.status() != "done":
        time.sleep(ASYNC_JOB_WAIT_TIME)
    all_legacy_tags = list(job.result())
    legacy_types_per_source = collections.defaultdict(list)
    resolved = {}
    with tqdm.tqdm(total=len(all_legacy_tags), desc="Aggregating legacy tags") as pbar:
        for tagrel in all_legacy_tags:
            legacy_tag = resolved.get(tagrel["target"])
            if not legacy_tag:
                legacy_tag = tag.Tag.get(tagrel["target"].split("/")[1])
                resolved[tagrel["target"]] = legacy_tag
            assert legacy_tag is not None
            tagrel["name"] = legacy_tag.name
            legacy_types_per_source[tagrel["source"]].append(tagrel)
            pbar.update(1)

    logging.info(
        f"Updating {len(all_legacy_tags)} legacy tags. This may take a while..."
    )

    errors = []
    with tqdm.tqdm(
        total=len(legacy_types_per_source), desc="Updating tagged objects"
    ) as pbar:
        for source, tags in legacy_types_per_source.items():
            obj_type, obj_id = source.split("/")

            obj = OBJECT_TYPES[obj_type].get(obj_id)
            if not obj:
                errors.append((source, f"Object not found: {obj_id}"))
                continue
            try:
                newtags = [
                    model.YetiTagInstance(
                        name=t["name"],
                        last_seen=t["last_seen"],
                        expires=t["expires"],
                        fresh=t["fresh"],
                    )
                    for t in tags
                ]
                obj.tags = newtags
                obj.save()
            except Exception as e:
                errors.append((source, str(e)))
                logging.error(f"Error updating {source}: {e}")

            pbar.update(1)

    for source, error in errors:
        logging.error(f"Error updating {source}: {error}")
    logging.info(
        f"Updated {len(legacy_types_per_source) - len(errors)} objects. {len(errors)} errors."
    )


def _merge_link_duplicates(keep: dict, duplicates: list[dict]) -> dict:
    """The fields a link's surviving edge takes from its duplicates.

    Every link_to() call bumps `count` on whichever edge its UPSERT matched,
    so the true count is the sum across duplicates. The edge was first seen
    when the oldest duplicate was created.
    """
    edges = [keep, *duplicates]
    oldest = min(edges, key=lambda e: datetime.datetime.fromisoformat(e["created"]))
    return {
        "count": sum(e.get("count", 1) for e in edges),
        "created": oldest["created"],
    }


def _dedupe_edges(db, collection: str, keys: list[str], merge=None) -> int:
    """Collapses edges sharing `keys` into the most recently modified one.

    When duplicates exist, a later UPSERT updated whichever one it matched,
    so the newest `modified` carries the last role, description or other
    value assigned. Returns how many edges were removed.
    """
    group_key = ", ".join(f"e.{key}" for key in keys)
    groups = db.db.aql.execute(
        f"""
        FOR e IN {collection}
          COLLECT k = [{group_key}] INTO edges = e
          FILTER LENGTH(edges) > 1
          RETURN (FOR edge IN edges SORT edge.modified DESC RETURN edge)
        """
    )
    edge_collection = db.db.collection(collection)
    removed = 0
    for edges in groups:
        keep, duplicates = edges[0], edges[1:]
        if merge:
            edge_collection.update({"_key": keep["_key"], **merge(keep, duplicates)})
        edge_collection.delete_many([{"_key": edge["_key"]} for edge in duplicates])
        removed += len(duplicates)
    return removed


def migration_4():
    """Removes duplicate ACL and link edges, then adds the unique indexes that
    stop concurrent link_to_acl() and link_to() calls creating more."""
    db = ArangoDatabase()
    db.connect(check_db_sync=False)
    removed_acls = _dedupe_edges(db, "acls", ["_from", "_to"])
    removed_links = _dedupe_edges(
        db, "links", ["_from", "_to", "type"], merge=_merge_link_duplicates
    )
    logging.info(
        f"Removed {removed_acls} duplicate ACL edges and {removed_links} "
        "duplicate link edges."
    )
    db.ensure_unique_edge_indexes(strict=True)


def _dedupe_vertices(db, collection: str, keys: list[str]) -> int:
    """Collapses duplicate documents sharing `keys` into the newest one and
    removes any incident `acls` / `links` edges on the discarded keys."""
    group_key = ", ".join(f"doc.{key}" for key in keys)
    groups = db.db.aql.execute(
        f"""
        FOR doc IN {collection}
          COLLECT k = [{group_key}] INTO docs = doc
          FILTER LENGTH(docs) > 1
          RETURN (
            FOR d IN docs
              SORT d.modified DESC, d.last_run DESC, TO_NUMBER(d._key) DESC
              RETURN d
          )
        """
    )
    vertex_collection = db.db.collection(collection)
    removed_ids: list[str] = []
    removed_keys: list[dict[str, str]] = []
    for docs in groups:
        for dup in docs[1:]:
            removed_keys.append({"_key": dup["_key"]})
            removed_ids.append(dup["_id"])
    if removed_keys:
        vertex_collection.delete_many(removed_keys)
        for edge_col in ("acls", "links"):
            if db.db.has_collection(edge_col):
                db.db.aql.execute(
                    f"""
                    FOR e IN {edge_col}
                      FILTER e._from IN @ids OR e._to IN @ids
                      REMOVE e IN {edge_col}
                    """,
                    bind_vars={"ids": removed_ids},
                )
    return len(removed_keys)


def migration_5():
    """Removes duplicate `tasks` and `agent_personas` rows by `name`, then adds
    unique `name` indexes on both collections."""
    db = ArangoDatabase()
    db.connect(check_db_sync=False)
    removed_tasks = _dedupe_vertices(db, "tasks", ["name"])
    removed_personas = _dedupe_vertices(db, "agent_personas", ["name"])
    logging.info(
        f"Removed {removed_tasks} duplicate tasks and {removed_personas} "
        "duplicate agent personas."
    )
    db.ensure_unique_vertex_indexes(strict=True)


ArangoMigrationManager.register_migration(migration_0)
ArangoMigrationManager.register_migration(migration_1)
ArangoMigrationManager.register_migration(migration_2)
ArangoMigrationManager.register_migration(migration_3)
ArangoMigrationManager.register_migration(migration_4)
ArangoMigrationManager.register_migration(migration_5)

if __name__ == "__main__":
    migration_manager = ArangoMigrationManager()
    migration_manager.migrate_to_latest()
