import datetime
import re
import unicodedata
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, ClassVar, Self

from pydantic import BaseModel, TypeAdapter, computed_field

from core.events import message
from core.events.producer import producer
from core.schemas.graph import RoleRelationship

if TYPE_CHECKING:
    from core.schemas import dfiq, entity, indicator, observable, rbac, user
    from core.schemas.graph import RelationshipTypes
    from core.schemas.tag import Tag

# Turns a context dict into the JSON form save() writes to the database.
_CONTEXT_ADAPTER = TypeAdapter(dict)


class YetiBaseModel(BaseModel):
    _exclude_overwrite: list[str] = list()
    __id: str | None = None

    _TIMELINE_IGNORE_FIELDS: ClassVar[set[str]] = {"modified"}

    def __init__(self, **data):
        super().__init__(**data)
        self.__id = data.get("__id", data.get("id", None))

    @computed_field(return_type=str)
    @property
    def id(self):
        return self.__id

    def clear_id(self) -> None:
        self.__id = None

    if TYPE_CHECKING:
        # These are provided at runtime by database_arango.ArangoYetiConnector,
        # which every persisted schema type mixes in. They are declared here
        # (type-check time only) so type checkers can resolve the calls the
        # model mixins below make on `self`. Non-persisted models such as
        # YetiTagInstance never call them.
        def save(self, *args: Any, **kwargs: Any) -> Self: ...

        def delete(self, *args: Any, **kwargs: Any) -> None: ...

        def neighbors(
            self, *args: Any, **kwargs: Any
        ) -> tuple[
            dict[
                str,
                "observable.ObservableTypes | entity.EntityTypes | indicator.IndicatorTypes | Tag | dfiq.DFIQTypes | user.User | rbac.Group",
            ],
            list[list["RelationshipTypes"]],
            int,
        ]: ...

        @property
        def extended_id(self) -> str: ...

    def semantic_documents(self) -> list[tuple[str, str]]:
        """Returns the texts to embed for semantic search, as (suffix, text).

        One object can produce several documents. That matters because an
        embedding encodes a single meaning: concatenating everything an object
        knows into one text yields a vector sitting at the average of those
        topics, matching none of them well. Embedding models also truncate --
        the default one silently cuts at roughly 110 words -- so a long
        combined document mostly gets discarded anyway.

        The suffix distinguishes an object's documents from each other; the
        indexer combines it with the object's extended_id to form the vector's
        id, and search groups the results back per object. Overrides should
        keep each document focused on one thing and return "self" first.
        """
        parts = []
        for label, field in (("Name", "name"), ("Value", "value")):
            value = getattr(self, field, None)
            if value:
                parts.append(f"{label}: {value}")

        description = getattr(self, "description", None)
        if description:
            parts.append(f"Description: {description}")

        tags = getattr(self, "tags", None) or getattr(self, "dfiq_tags", None) or []
        tag_names = [getattr(t, "name", None) or str(t) for t in tags]
        if tag_names:
            parts.append(f"Tags: {', '.join(tag_names)}")

        return [("self", "\n".join(parts))]


class YetiContextModel(YetiBaseModel):
    context: list[dict] = []

    def add_context(
        self,
        source: str,
        context: dict,
        skip_compare: set = set(),
        overwrite: bool = False,
    ):
        """Adds context to a Yeti object.

        Args:
            source: The source of the context.
            context: The context to add.
            skip_compare: Fields to skip when comparing context.
            overwrite: Whether to overwrite existing context regardless of comparison.
        """
        context["source"] = source
        # Compare and store the context in the form it has once saved. Feeds
        # pass datetime / pandas Timestamp / NaN values, which come back from
        # the database as ISO strings / None; compared raw, an identical
        # context never matches the reloaded entry, so a copy is appended
        # every time the same item is processed again.
        context = _CONTEXT_ADAPTER.dump_python(context, mode="json")
        compare_fields = set(context.keys()) - skip_compare - {"source"}

        found_idx = -1
        temp_context = {key: context.get(key) for key in compare_fields}

        for idx, db_context in enumerate(list(self.context)):
            if db_context["source"] != source:
                continue
            if overwrite:
                found_idx = idx
                break
            temp_db = {key: db_context.get(key) for key in compare_fields}

            if temp_db == temp_context:
                found_idx = idx
                break

        if found_idx != -1:
            self.context[found_idx] = context
        else:
            self.context.append(context)

        return self.save()

    def delete_context(self, source: str, context: dict, skip_compare: set = set()):
        """Deletes context from an observable."""
        compare_fields = set(context.keys()) - skip_compare - {"source"}
        for idx, db_context in enumerate(list(self.context)):
            if db_context["source"] != source:
                continue
            for field in compare_fields:
                if db_context.get(field) != context.get(field):
                    break
            else:
                del self.context[idx]
                break

        return self.save()


class YetiAclModel(YetiBaseModel):
    _acls: dict[str, RoleRelationship] = {}

    def __init__(self, **data):
        super().__init__(**data)
        for name, value in data.get("acls", {}).items():
            self._acls[name] = RoleRelationship(**value)

    @computed_field(return_type=dict[str, RoleRelationship])
    @property
    def acls(self):
        return self._acls

    def get_acls(self, direct=False) -> None:
        """Returns the permissions assigned to a user.
        Args:
            user: The user to check permissions for.
        """
        # Avoid circular dependency (rbac/user both import from this module).
        from core.schemas import rbac, user

        vertices, paths, total = self.neighbors(
            graph="acls", direction="inbound", max_hops=1 if direct else 2
        )
        for path in paths:
            source = path[-1].source  # inbound, so source is last.
            for edge in path:
                if not isinstance(edge, RoleRelationship):
                    continue
                if edge.target == self.extended_id:
                    identity = vertices[source]
                    if isinstance(identity, rbac.Group):
                        self._acls[identity.name] = edge
                    if isinstance(identity, user.User):
                        self._acls[identity.username] = edge


class YetiModel(YetiBaseModel):
    total_links: int | None = None
    aggregated_links: dict[str, dict[str, int]] | None = None


class YetiTagInstance(YetiBaseModel):
    name: str
    last_seen: datetime.datetime
    expires: datetime.datetime | None = None
    fresh: bool


def _fold_accent(char: str) -> str:
    """A Latin letter without its accent, or the character unchanged.

    Folding only when the result is ASCII matters: decomposing and dropping
    combining marks is how 'é' becomes 'e', but in other scripts the mark is
    part of the letter, and dropping it turns Japanese 'ガ' into 'カ' or
    Cyrillic 'й' into 'и' -- different words.
    """
    base = "".join(
        c for c in unicodedata.normalize("NFKD", char) if not unicodedata.combining(c)
    )
    return base if base and base.isascii() else char


def normalize_name(tag_name: str) -> str:
    """Normalizes a tag name, keeping letters and digits in every script.

    Compatibility forms are folded (fullwidth letters, superscript digits),
    Latin accents are dropped, the name is lower-cased, runs of whitespace
    become "_", and anything that is not a letter, combining mark, digit or one
    of "_.:-" is removed.
    """
    tag_name = unicodedata.normalize("NFKC", tag_name)
    tag_name = "".join(_fold_accent(c) for c in tag_name).strip().lower()
    tag_name = re.sub(r"\s+", "_", tag_name)
    return "".join(
        c for c in tag_name if c in "_.:-" or unicodedata.category(c)[0] in "LMN"
    )


class YetiTagModel(YetiBaseModel):
    tags: list[YetiTagInstance] = []

    def delete(self, all_versions: bool = False):
        super().delete(all_versions=all_versions)

    def tag(
        self,
        tags: Iterable[str],
        clear: bool = False,
        normalized: bool = True,
        expiration: datetime.timedelta | None = None,
    ):
        """Adds or updates tags on an object.

        Includes options for normalization, expiration, and clearing existing tags.

        Args:
            tags: A list or iterable of tag names to be added or updated.
                If a single string is provided, it will be converted to a list.
            clear: If True, clears all existing tags before adding the new ones.
                Defaults to False.
            normalized: If True, normalizes the tag names using `normalize_name`.
                Defaults to True.
            expiration: Specifies the expiration time for the tags.
                If not provided, the default expiration for each tag is used.

        Raises:
            RuntimeError: If an empty tag name is encountered after normalization.

        Returns:
            self: The updated object with the new or modified tags.
        """
        from core.schemas import tag

        if isinstance(tags, str):  # common strings are also technically iterables.
            tags = [tags]

        old_tags = [tag.name for tag in self.tags]
        actual_tags = []
        for tag_name in tags:
            new_tag_name = tag_name.strip()
            if normalized:
                new_tag_name = normalize_name(new_tag_name)
            if not new_tag_name:
                raise RuntimeError(
                    f"Cannot tag object with empty tag: '{new_tag_name}' -> '{tag_name}'"
                )
            actual_tags.append(new_tag_name)

        if clear:
            self.tags = []

        extra_tags = set()
        for tag_name in actual_tags:
            db_tag = tag.Tag.find_replacing(tag_name)

            # Attempt to find actual tag
            if not db_tag:
                db_tag = tag.Tag.find(name=tag_name)
                if not db_tag:
                    db_tag = tag.Tag(name=tag_name).save()

            action = (
                message.EventType.new
                if db_tag.name not in self.tags
                else message.EventType.update
            )

            expiration = expiration or db_tag.default_expiration
            now = datetime.datetime.now(tz=datetime.timezone.utc)
            for i, tag_instance in enumerate(self.tags):
                if tag_instance.name == db_tag.name:
                    self.tags[i].last_seen = now
                    self.tags[i].expires = now + expiration
                    self.tags[i].fresh = True
                    action = message.EventType.update
                    break
            else:
                self.tags.append(
                    YetiTagInstance(
                        name=db_tag.name,
                        last_seen=now,
                        expires=now + expiration,
                        fresh=True,
                    )
                )
                action = message.EventType.new
                db_tag.increment_count(1)

            producer.publish_event(
                message.TagEvent(
                    type=action,
                    tagged_object=self,
                    tag_object=db_tag,
                )
            )

            extra_tags |= set(db_tag.produces)

        extra_tags = extra_tags - set(tags) - set(tag.name for tag in self.tags)
        if extra_tags:
            self.tag(list(extra_tags), clear=False)

        removed_tags = set(old_tags) - set(actual_tags)
        if clear:
            for tag_name in removed_tags:
                removed_tag = tag.Tag.find(name=tag_name)
                if not removed_tag:
                    continue
                removed_tag.increment_count(-1)

                producer.publish_event(
                    message.TagEvent(
                        type=message.EventType.delete,
                        tagged_object=self,
                        tag_object=removed_tag,
                    )
                )

        self.save()
        return self

    def expire_tag(self, name: str):
        """Expire a tag in an object.

        Args:
            name: The name of the tag to expire.
        """
        for i, tag in enumerate(self.tags):
            if tag.name == name:
                self.tags[i].expires = datetime.datetime.now(tz=datetime.timezone.utc)
                self.tags[i].fresh = False
                break
        self.save()

    def expire_tags(self, now: datetime.datetime | None = None):
        """Expire all tags in an object if the expiration date is due."""
        if not now:
            now = datetime.datetime.now(tz=datetime.timezone.utc)
        for i, tag in enumerate(self.tags):
            if tag.expires is None:
                continue
            self.tags[i].fresh = tag.expires > now
        self.save()

    def get_tags(self):
        return {tag.name: tag for tag in self.tags}

    def clear_tags(self):
        """Clear all tags in an object."""
        from core.schemas import tag

        for obj_tag in self.tags:
            db_tag = tag.Tag.find(name=obj_tag.name)
            if not db_tag:
                continue
            db_tag.count -= 1
            db_tag.save()
        self.tags = []
        self.save()
