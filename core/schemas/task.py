import datetime
import json
import logging
import pathlib
import re
from enum import Enum
from io import BytesIO
from typing import TYPE_CHECKING, ClassVar, Literal, Pattern, cast
from zipfile import ZipFile

import numpy as np
import pandas as pd
import requests
from dateutil import parser
from pydantic import BaseModel, ConfigDict, Field, computed_field

from core import database_arango
from core.clients import file_storage
from core.config.config import yeti_config
from core.events import message

# if TYPE_CHECKING:
from core.events.message import EventMessage, LogMessage
from core.events.producer import producer
from core.schemas.model import YetiModel
from core.schemas.observable import Observable
from core.schemas.template import Template

FILE_STORAGE_CLIENT = file_storage.get_client(
    yeti_config.get("system", "export_path", "/opt/yeti/exports")
)

# How long a claim on a task stays valid; past it the task is claimable again
# even if it is still marked as running (the worker holding it likely died).
TASK_LEASE = datetime.timedelta(
    seconds=int(yeti_config.get("system", "task_lease_seconds", 6 * 3600))
)


def now():
    return datetime.datetime.now(datetime.timezone.utc)


class TaskStatus(str, Enum):
    idle = "idle"
    running = "running"
    completed = "completed"
    failed = "failed"


class TaskType(str, Enum):
    feed = "feed"
    analytics = "analytics"
    export = "export"
    oneshot = "oneshot"
    event = "event"
    log = "log"


class TaskParams(BaseModel):
    params: dict = Field(default_factory=dict)


class Task(YetiModel, database_arango.ArangoYetiConnector):
    model_config = ConfigDict(str_strip_whitespace=True)
    _collection_name: ClassVar[str] = "tasks"
    _type_filter: ClassVar[str] = ""
    _defaults: ClassVar[dict] = {}
    _root_type: Literal["task"] = "task"
    _logger = None

    if TYPE_CHECKING:
        # Each concrete task subclass declares `type` as its own
        # Literal[TaskType.*] field. Declared here as a property (type-check time
        # only, so not a required field) so code holding a base Task can resolve
        # `.type`.
        @property
        def type(self) -> "TaskType": ...

    # id: str | None = None
    name: str
    enabled: bool = False
    description: str = ""
    status: TaskStatus = TaskStatus.idle
    status_message: str = ""
    last_run: datetime.datetime | None = None
    started_at: datetime.datetime | None = None

    # only used for cron tasks
    frequency: datetime.timedelta | None = None

    @property
    def logger(self):
        if self._logger is None:
            self._logger = logging.getLogger(f"task.{self.type}.{self.name}")
            self._logger.propagate = False
            formatter = logging.Formatter(
                "[%(asctime)s: %(levelname)s/%(processName)s/%(name)s] %(message)s"
            )
            handler = logging.StreamHandler()
            handler.setFormatter(formatter)
            self._logger.addHandler(handler)
        return self._logger

    @computed_field(return_type=Literal["task"])
    @property
    def root_type(self):
        return self._root_type

    def claim(self, lease: datetime.timedelta | None = None) -> bool:
        """Marks the task as running, unless someone else already did.

        The test and the write happen in a single AQL statement, so exactly one
        of several concurrent callers can succeed. Returns False when the task
        is already running and its claim has not outlived *lease*, which
        defaults to TASK_LEASE.
        """
        # `is None`, not `or`: timedelta(0) is falsy but a meaningful lease.
        lease = TASK_LEASE if lease is None else lease
        claimed_at = now()
        aql = """
        FOR t IN tasks
          FILTER t._key == @key
          FILTER t.status != @running
              OR t.started_at == null
              OR DATE_TIMESTAMP(t.started_at) < DATE_TIMESTAMP(@cutoff)
          UPDATE t WITH { status: @running, started_at: @claimed_at } IN tasks
          RETURN NEW
        """
        args = {
            "key": self.id,
            "running": TaskStatus.running.value,
            "cutoff": (claimed_at - lease).isoformat(),
            "claimed_at": claimed_at.isoformat(),
        }
        claimed = list(
            database_arango.execute_aql_with_conflict_retry(self._db, aql, args)
        )
        if not claimed:
            return False
        self.status = TaskStatus.running
        self.started_at = claimed_at
        return True

    @classmethod
    def find_or_create(cls, name: str) -> "Task":
        """Returns the task called *name*, inserting it from _defaults if absent.

        Every Yeti process registers every plugin at startup, so several can
        miss the same name at once and each insert its own row. An UPSERT
        alone does not prevent that: ArangoDB runs its lookup and its write as
        separate steps. `exclusive` serialises writes to the collection, so a
        concurrent UPSERT finds the first one's row; only a miss takes that
        lock. `UPDATE {}` writes nothing, so an existing row comes back as
        stored, operator edits included.

        *cls* must be a concrete task class, because a missing row is built
        from its _defaults: the abstract Task has no type to store, and an
        ExportTask (template_name has no default) can be found this way but
        not created.
        """
        task = cls.find(name=name)
        if task is not None:
            return task
        task_dict = cls._defaults.copy()
        task_dict["name"] = name
        insert_doc = json.loads(
            cls(**task_dict).model_dump_json(exclude={"acls", "id"})
        )
        aql = """
        UPSERT { name: @name }
        INSERT @insert_doc
        UPDATE {} IN tasks
        OPTIONS { exclusive: true }
        RETURN { new: NEW, old: OLD }
        """
        # The name as stored (after str_strip_whitespace), so the lookup and
        # the row it would insert cannot disagree.
        args = {"name": insert_doc["name"], "insert_doc": insert_doc}
        result = list(
            database_arango.execute_aql_with_conflict_retry(
                cls._db, aql, args, retry_on_unique_violation=True
            )
        )[0]
        document = result["new"]
        document["__id"] = document.pop("_key")
        task = cls.load(document)
        # OLD is null only when this call inserted the row; a process that
        # lost the race got the winner's row and must not announce it again.
        if result["old"] is None:
            logging.info(f"Task {task.name} not found in database, created.")
            try:
                producer.publish_event(
                    message.ObjectEvent(type=message.EventType.new, yeti_object=task)
                )
            except Exception:
                logging.exception("Error while publishing event")
        return task

    def run(self, *args, **kwargs):
        """Runs the task"""
        raise NotImplementedError("run() must be implemented in subclass")

    @classmethod
    def load(cls, object: dict) -> "TaskTypes":
        # If this is called using Task, then return a Task or AnalyticsTask
        if cls == Task and object["type"] in TYPE_MAPPING:
            cls = TYPE_MAPPING[object["type"]]
        # Otherwise, use the actual cls.
        return cast("TaskTypes", cls(**object))


class FeedTask(Task):
    type: Literal[TaskType.feed] = TaskType.feed

    def add_feed_context(self, observable: Observable, context: dict) -> None:
        """Adds context to an observable."""
        observable.add_context(source=f"feed:{self.name}", context=context)

    def _unzip_content(self, content: bytes) -> bytes:
        """Unzip the content of a response.

        Args:
            content: The content to unzip.

        Returns:
            The unzipped content.
        """
        f = ZipFile(BytesIO(content))
        name = f.namelist()[0]
        return f.read(name)

    def _filter_observables_by_time(
        self, df: pd.DataFrame, column: str
    ) -> pd.DataFrame:
        """Filter a dataframe by comparing the datetime in a column to the last run time.

        Args:
            df: The dataframe to filter.
            column: The column containing the datetime to compare.

        Returns:
            A filtered dataframe.
        """
        if self.last_run:
            logging.debug(f"Filtering {len(df)} observables by time.")
            logging.debug(f"Last run: {self.last_run}")
            logging.debug(f"Column: {column}")
            df = df[df[column] > np.datetime64(self.last_run)]
        return df

    def _make_request(
        self,
        url: str,
        method: str = "get",
        headers: dict = {},
        auth: tuple | None = (),
        params: dict = {},
        data: dict = {},
        json_data: dict = {},
        verify: bool = True,
        sort: bool = True,
        no_cache: bool = False,
    ) -> requests.Response | None:
        """Helper function. Performs an HTTP request on ``source`` and returns request object.

        Args:
            method: Optional HTTP method to use, e.g. "get" or "post".
            headers: Optional headers to be added to the HTTP request.
            auth: Username / password tuple to be sent along with the HTTP request.
            params: Optional param to be added to the HTTP GET request.
            data: Optional param to be added to the HTTP POST request.
            verify: Enforce (True) or skip (False) SSL verification.
            no_cache: Return the requests content even if they're older than the last run.

        Returns:
            requests object.
        """
        if json_data:
            response = getattr(requests, method.lower())(
                url,
                headers=headers,
                auth=auth,
                proxies=yeti_config.get("proxy"),
                params=params,
                json=json_data,
                verify=verify,
                stream=True,
            )
        else:
            response = getattr(requests, method.lower())(
                url,
                headers=headers,
                auth=auth,
                proxies=yeti_config.get("proxy"),
                params=params,
                data=data,
                verify=verify,
                stream=True,
            )

        if response.status_code != 200:
            raise RuntimeError(f"{url} returned code: {response.status_code}")

        if not sort:
            return response

        if no_cache:
            return response

        last_modified_header = response.headers.get("Last-Modified")
        if self.last_run is not None and last_modified_header:
            last_modified = parser.parse(last_modified_header)
            if self.last_run > last_modified:
                msg = (
                    f"{url}: Last-Modified header ({last_modified_header}) "
                    "before last-run ({self.last_run})"
                )
                logging.debug(msg)
                return

        return response


class AnalyticsTask(Task):
    acts_on: list[str] = []  # By default act on all observables
    type: Literal[TaskType.analytics] = TaskType.analytics

    def run(self):
        """Filters observables to analyze and then calls each()"""
        targets, _ = Observable.filter(query_args={"type__in": self.acts_on})
        self.bulk(targets)

    def bulk(self, observables: list[Observable]):
        """Analyzes a set of observables. Can be overriden if needed."""
        for observable in observables:
            assert observable.id is not None
            self.each(observable)
            self.analysis_done(observable.id)

    def analysis_done(self, observable_id: str):
        """Updates the status of the analysis for a given observable"""
        # TODO: Write a function that just updates a single field.
        observable = Observable.get(observable_id)
        assert observable is not None
        observable.last_analysis[self.name] = now()
        observable.save()

    def each(self, observable: Observable, /) -> Observable:
        """Analyzes a single observable.

        Args:
            observable: The observable to analyze.

        Returns:
            The observable that was processed, to track last analysis."""
        raise NotImplementedError


class OneShotTask(Task):
    type: Literal[TaskType.oneshot] = TaskType.oneshot
    acts_on: list[str] = []  # By default act on all observables

    def run(self, params: dict):
        """Runs the task.

        By default, we extract the 'value' parameter and get the corresponding
        observable which we pass to each().

        Args:
            params: Parameters to run the task with.
        """
        results, count = Observable.filter(
            query_args={"type__in": self.acts_on, "value": params["value"]}
        )
        if not count:
            logging.warning(
                f"Could not find observable with value {params['value']} with type in {self.acts_on}"
            )
            return
        self.each(results[0])

    def each(self, observable: Observable, /) -> None:
        """Analyzes a single observable.

        Args:
            observable: The observable to analyze.
        """
        raise NotImplementedError


class ExportTask(Task):
    type: Literal[TaskType.export] = TaskType.export

    include_tags: list[str] = []
    exclude_tags: list[str] = []
    ignore_tags: list[str] = []
    fresh_tags: bool = True
    acts_on: list[str] = []  # observable type names to export, e.g. ["ipv4"]
    template_name: str
    sha256: str | None = None
    owner: str | None = None

    @property
    def file_name(self) -> str:
        """Returns the sanitized download filename for the export."""
        safe_name = re.sub(
            r"[^A-Za-z0-9_.\-]", "_", self.name.replace(" ", "_").lower()
        )
        return pathlib.Path(safe_name).name

    @property
    def storage_file_name(self) -> str:
        """Returns the storage key for this export's rendered output, scoped
        to its immutable id so a reused name can never read another export's file."""
        if not self.id:
            raise ValueError(
                "ExportTask must be saved before accessing its output file"
            )
        return f"{self.id}_{self.file_name}"

    def delete_file(self) -> None:
        """Deletes this export's rendered file from storage if present."""
        if not self.id:
            return
        try:
            FILE_STORAGE_CLIENT.delete_file(self.storage_file_name)
        except FileNotFoundError:
            pass
        except Exception:
            logging.warning(
                "Failed to delete export file %s",
                self.storage_file_name,
                exc_info=True,
            )

    def delete(self, *args, **kwargs) -> None:
        self.delete_file()
        super().delete(*args, **kwargs)

    def run(self) -> None:
        """Runs the export asynchronously."""
        from core.schemas import rbac
        from core.schemas.user import User

        owner_user = User.find(username=self.owner) if self.owner else None
        if (
            rbac.RBAC_ENABLED
            and self.owner
            and (not owner_user or not owner_user.enabled)
        ):
            export_data = []
        else:
            export_data = self.get_tagged_data(
                acts_on=self.acts_on,
                include_tags=self.include_tags,
                exclude_tags=self.exclude_tags,
                ignore_tags=self.ignore_tags,
                fresh_tags=self.fresh_tags,
                user=owner_user,
            )

        template = Template.find(name=self.template_name)
        assert template is not None
        logging.info(
            f"Rendering template {template.name} to {FILE_STORAGE_CLIENT.file_path(self.storage_file_name)}"
        )

        FILE_STORAGE_CLIENT.put_file(
            self.storage_file_name,
            (template.render(export_data, None) or "").encode(),
        )

    @property
    def file_contents(self) -> bytes:
        return FILE_STORAGE_CLIENT.get_file(self.storage_file_name)

    def get_tagged_data(
        self,
        acts_on: list[str],
        include_tags: list[str],
        exclude_tags: list[str],
        ignore_tags: list[str],
        fresh_tags: bool,
        user=None,
    ):
        args = {
            "acts_on": acts_on,
            "include": include_tags,
            "exclude": exclude_tags,
            "ignore": ignore_tags,
            "fresh": fresh_tags,
        }

        results = database_arango.tagged_observables_export(Observable, args, user=user)
        return results


class EventTask(Task):
    """A task that is triggered for each matched event."""

    type: Literal[TaskType.event] = TaskType.event
    acts_on: str = ""  # By default act on everything
    _compiled_acts_on: Pattern | None = None

    @property
    def compiled_acts_on(self):
        if self._compiled_acts_on is None:
            self._compiled_acts_on = re.compile(self.acts_on)
        return self._compiled_acts_on

    def run(self, message: EventMessage):
        """Runs the task.

        Args:
            params: Parameters to run the task with.
        """
        raise NotImplementedError


class LogTask(Task):
    """A task that is triggered for each matched event."""

    type: Literal[TaskType.log] = TaskType.log
    acts_on: str = ""  # By default act on everything

    def run(self, message: LogMessage):
        """Runs the task.

        Args:
            params: Parameters to run the task with.
        """
        raise NotImplementedError


TYPE_MAPPING = {
    "feed": FeedTask,
    "analytics": AnalyticsTask,
    "oneshot": OneShotTask,
    "export": ExportTask,
    "event": EventTask,
    "log": LogTask,
}


TaskTypes = FeedTask | AnalyticsTask | OneShotTask | ExportTask | EventTask | LogTask
