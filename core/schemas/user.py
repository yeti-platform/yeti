import datetime
import json
import logging
import secrets
from typing import Any, ClassVar, Literal, Self

import bcrypt
import jwt
from pydantic import BaseModel, ConfigDict, Field, computed_field

from core import database_arango
from core.config.config import yeti_config
from core.events import message
from core.events.producer import producer
from core.helpers import now
from core.schemas import graph, rbac, roles
from core.schemas.model import YetiModel

RBAC_DEFAULT_ROLES = {
    "reader": roles.Role.READER,
    "writer": roles.Role.WRITER,
}
SECRET_KEY = yeti_config.get("auth", "secret_key")
if not SECRET_KEY:
    raise RuntimeError("You must set auth.secret_key in the configuration file.")
ALGORITHM = yeti_config.get("auth", "algorithm")


def create_access_token(
    data: dict, expires_delta: datetime.timedelta | None = None
) -> str:
    to_encode = data.copy()
    if expires_delta:
        to_encode["exp"] = datetime.datetime.now(datetime.timezone.utc) + expires_delta
    else:
        to_encode.pop("exp", None)
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


class RegisteredApiKey(BaseModel):
    name: str
    sub: str
    scopes: list[str]
    created: datetime.datetime = Field(default_factory=now)
    exp: datetime.datetime | None = None
    last_used: datetime.datetime | None = None
    enabled: bool = True
    jti: str | None = None

    @computed_field
    @property
    def expired(self) -> bool:
        if self.exp is None:
            return False
        return self.exp <= datetime.datetime.now(tz=datetime.timezone.utc)


class User(YetiModel, database_arango.ArangoYetiConnector):
    model_config = ConfigDict(str_strip_whitespace=True)
    _collection_name: ClassVar[str] = "users"
    _root_type: Literal["user"] = "user"
    _type_filter: ClassVar[None] = None

    username: str
    enabled: bool = True
    admin: bool = False
    api_keys: dict[str, RegisteredApiKey] | None = {}

    global_role: int = RBAC_DEFAULT_ROLES[
        str(yeti_config.get("rbac", "default_global_role", default="writer"))
    ]

    @computed_field(return_type=Literal["user"])
    @property
    def root_type(self):
        return self._root_type

    @classmethod
    def load(cls, object: dict) -> Self:
        return cls(**object)

    def _identity_filter(self) -> tuple[str, dict[str, Any]]:
        if self.id is not None:
            return "u._key == @key", {"key": self.id}
        return "u.username == @username", {"username": self.username}

    def _load_and_publish_update(self, doc: dict[str, Any]) -> Self:
        doc["__id"] = doc.pop("_key")
        updated = self.__class__.load(doc)
        try:
            event = message.ObjectEvent(
                type=message.EventType.update,
                yeti_object=database_arango._event_object(updated),
            )
            producer.publish_event(event)
        except Exception:
            logging.exception("Error while publishing event")
        return updated

    def update_fields(self, fields: dict[str, Any]) -> Self | None:
        """Atomically updates only the given top-level fields on this user."""
        filter_clause, bind_vars = self._identity_filter()
        bind_vars["fields"] = fields
        aql = f"""
        FOR u IN users
            FILTER {filter_clause}
            UPDATE u WITH @fields IN users
            RETURN NEW
        """
        docs = list(
            database_arango.execute_aql_with_conflict_retry(self._db, aql, bind_vars)
        )
        if not docs:
            return None
        return self._load_and_publish_update(docs[0])

    def create_api_key(
        self,
        key_name: str,
        scopes: list[str] | None = None,
        expiration_delta: datetime.timedelta | None = None,
    ) -> str:
        exp = None
        if expiration_delta:
            exp = datetime.datetime.now(datetime.timezone.utc) + expiration_delta
        api_key = RegisteredApiKey(
            name=key_name,
            sub=self.username,
            scopes=scopes or ["all"],
            exp=exp,
            jti=secrets.token_urlsafe(16),
        )
        api_key_payload = json.loads(api_key.model_dump_json())
        filter_clause, bind_vars = self._identity_filter()
        bind_vars["name"] = key_name
        bind_vars["api_key"] = api_key_payload
        aql = f"""
        FOR u IN users
            FILTER {filter_clause}
            LET existing = IS_OBJECT(u.api_keys) ? u.api_keys : {{}}
            UPDATE u WITH {{ api_keys: MERGE(existing, {{ [@name]: @api_key }}) }} IN users
            OPTIONS {{ mergeObjects: false }}
            RETURN NEW
        """
        docs = list(
            database_arango.execute_aql_with_conflict_retry(self._db, aql, bind_vars)
        )
        if not docs:
            raise ValueError(f"User {self.username} not found")
        updated = self._load_and_publish_update(docs[0])
        self.api_keys = updated.api_keys
        return create_access_token(api_key_payload, expires_delta=expiration_delta)

    def validate_api_key_payload(self, payload) -> RegisteredApiKey:
        sub = payload.get("sub")
        key_name = payload.get("name")
        if not self.api_keys or key_name not in self.api_keys or sub != self.username:
            raise ValueError("Could not validate credentials")

        key = self.api_keys[key_name]
        if key.jti is not None and payload.get("jti") != key.jti:
            raise ValueError("Could not validate credentials")
        if not key.enabled:
            raise ValueError("API key disabled.")
        if key.expired:
            raise ValueError("API key expired.")

        return key

    def toggle_api_key(self, api_key_name: str) -> RegisteredApiKey | None:
        filter_clause, bind_vars = self._identity_filter()
        bind_vars["name"] = api_key_name
        aql = f"""
        FOR u IN users
            FILTER {filter_clause}
            FILTER IS_OBJECT(u.api_keys) AND HAS(u.api_keys, @name)
            LET toggled = MERGE(u.api_keys[@name], {{ enabled: !u.api_keys[@name].enabled }})
            UPDATE u WITH {{ api_keys: MERGE(u.api_keys, {{ [@name]: toggled }}) }} IN users
            OPTIONS {{ mergeObjects: false }}
            RETURN NEW
        """
        docs = list(
            database_arango.execute_aql_with_conflict_retry(self._db, aql, bind_vars)
        )
        if not docs:
            return None
        updated = self._load_and_publish_update(docs[0])
        self.api_keys = updated.api_keys
        assert updated.api_keys is not None
        return updated.api_keys[api_key_name]

    def delete_api_key(self, api_key_name: str) -> None:
        filter_clause, bind_vars = self._identity_filter()
        bind_vars["name"] = api_key_name
        aql = f"""
        FOR u IN users
            FILTER {filter_clause}
            LET existing = IS_OBJECT(u.api_keys) ? u.api_keys : {{}}
            UPDATE u WITH {{ api_keys: UNSET(existing, @name) }} IN users
            OPTIONS {{ mergeObjects: false }}
            RETURN NEW
        """
        docs = list(
            database_arango.execute_aql_with_conflict_retry(self._db, aql, bind_vars)
        )
        if docs:
            updated = self._load_and_publish_update(docs[0])
            self.api_keys = updated.api_keys
        elif self.api_keys and api_key_name in self.api_keys:
            del self.api_keys[api_key_name]

    def delete(self, all_versions: bool = True) -> None:
        """Deletes the user and any ExportTasks owned by this username."""
        from core.schemas.task import ExportTask, TaskType

        if self.username:
            exports, _ = ExportTask.filter(
                {"type__in": [TaskType.export], "owner__in": [self.username]},
                count=0,
            )
            for export in exports:
                export.delete()
        super().delete(all_versions=all_versions)

    def has_permissions(
        self, target: str, permissions: roles.Permission | roles.Role
    ) -> bool:
        return graph.RoleRelationship.has_permissions(self, target, permissions)

    def has_global_role(self, role: roles.Permission) -> bool:
        return self.global_role & role == role

    def get_groups(self) -> list[rbac.Group]:
        """Get the groups this user is a member of."""
        groups, paths, total = self.neighbors(
            graph="acls",
            direction="outbound",
            max_hops=1,
            target_types=["rbacgroup"],
            user=self,
        )
        all_groups = {}
        for path in paths:
            for edge in path:
                assert isinstance(edge, graph.RoleRelationship)
                group = groups[edge.target]
                if not isinstance(group, rbac.Group):
                    continue
                group._acls[self.username] = edge
                all_groups[group.name] = group
        return [g for g in groups.values() if isinstance(g, rbac.Group)]


class UserSensitive(User):
    password: str = ""

    @classmethod
    def load(cls, object: dict) -> Self:
        return cls(**object)

    def set_password(self, plain_password: str) -> None:
        hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt())
        self.password = hashed.decode("utf-8")

    def update_password(self, plain_password: str) -> Self | None:
        self.set_password(plain_password)
        return self.update_fields({"password": self.password})

    def verify_password(self, plain_password: str) -> bool:
        # Existing hashes were produced by passlib's bcrypt backend; they are
        # standard `$2b$` bcrypt hashes that checkpw verifies unchanged. Guard
        # the empty/never-set default so it returns False instead of raising.
        if not self.password:
            return False
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), self.password.encode("utf-8")
        )
