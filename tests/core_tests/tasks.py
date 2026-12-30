import datetime
import threading
import time
import unittest
from typing import ClassVar
from unittest import mock

from core import database_arango, taskmanager
from core.config.config import yeti_config
from core.events import message
from core.events.producer import producer
from core.schemas import observable as _observable
from core.schemas.observable import Observable
from core.schemas.task import (
    TASK_LEASE,
    AnalyticsTask,
    ExportTask,
    FeedTask,
    OneShotTask,
    Task,
    TaskParams,
    TaskStatus,
    TaskType,
)
from core.schemas.template import Template


class TaskTest(unittest.TestCase):
    def setUp(self) -> None:
        class FakeTask(FeedTask):
            # classvar
            _DATA: ClassVar[list[str]] = ["asd1.com", "asd2.com", "asd3.com"]
            _defaults: ClassVar[dict] = {
                "frequency": datetime.timedelta(hours=1),
                # "source": "https://bazaar.abuse.ch/export/csv/recent/",
                "description": "Dummy feed",
                "enabled": True,
            }

            def run(self):
                for item in self._DATA:
                    _observable.save(value=item)

        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        self.fake_task_class = FakeTask

    def test_register_task(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = taskmanager.TaskManager.get_task("FakeTask")
        self.assertEqual(task.name, "FakeTask")
        self.assertEqual(task.type, TaskType.feed)
        self.assertEqual(task.description, "Dummy feed")
        self.assertEqual(task.frequency, datetime.timedelta(hours=1))
        self.assertIsNone(task.last_run)

    def test_registered_task_is_in_db(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = Task.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.name, "FakeTask")
        self.assertEqual(task.type, TaskType.feed)
        self.assertEqual(task.description, "Dummy feed")
        self.assertEqual(task.frequency, datetime.timedelta(hours=1))
        self.assertIsNone(task.last_run)

    def test_task_types(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = taskmanager.TaskManager.get_task("FakeTask")
        time.sleep(0.5)
        tasks, total = Task.filter({"type": "feed"})
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].name, "FakeTask")
        self.assertIsInstance(tasks[0], Task)
        task = self.fake_task_class.find(name="FakeTask")
        self.assertIsInstance(task, self.fake_task_class)

    def _fake_task_rows(self) -> list[Task]:
        return [t for t in Task.list() if t.name == "FakeTask"]

    def test_register_task_returns_existing_row_as_stored(self) -> None:
        """A process whose find() missed because another process inserted the
        row in the meantime must reuse that row, not add its own, and must not
        reset what an operator changed on it."""
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        task.enabled = False
        task.frequency = datetime.timedelta(minutes=5)
        task.description = "edited"
        edited = task.save()

        with mock.patch.object(self.fake_task_class, "find", return_value=None):
            taskmanager.TaskManager.register_task(self.fake_task_class)

        rows = self._fake_task_rows()
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0].enabled)
        self.assertEqual(rows[0].frequency, datetime.timedelta(minutes=5))
        self.assertEqual(rows[0].description, "edited")
        cached = taskmanager.TaskManager.get_task("FakeTask")
        self.assertIsInstance(cached, self.fake_task_class)
        self.assertEqual(cached.id, edited.id)
        self.assertFalse(cached.enabled)
        self.assertEqual(cached.frequency, datetime.timedelta(minutes=5))
        self.assertEqual(cached.description, "edited")

    def test_concurrent_register_task_creates_one_row(self) -> None:
        """Every Yeti process registers every plugin at startup, and they start
        together. find() is patched to miss so that every thread reaches the
        write, which is the window the race needs. Repeated because a plain
        UPSERT (without `exclusive`) only duplicates in some attempts."""
        for attempt in range(5):
            database_arango.db.truncate("tasks")
            # Timeouts so a thread that never arrives or never returns fails
            # the test instead of hanging the run.
            barrier = threading.Barrier(16, timeout=30)
            errors = []

            def register() -> None:
                try:
                    barrier.wait()
                    taskmanager.TaskManager.register_task(self.fake_task_class)
                except Exception as error:
                    errors.append(error)

            with mock.patch.object(self.fake_task_class, "find", return_value=None):
                threads = [threading.Thread(target=register) for _ in range(16)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=60)

            self.assertFalse([t for t in threads if t.is_alive()])
            self.assertEqual(errors, [])
            self.assertEqual(len(self._fake_task_rows()), 1, f"attempt {attempt}")

    def test_register_task_publishes_new_event_once(self) -> None:
        """The `new` event announces a task row, so it must fire once per row
        actually created, not once per process that tried to create it."""
        with (
            mock.patch.object(producer, "publish_event") as publish_event,
            mock.patch.object(self.fake_task_class, "find", return_value=None),
        ):
            taskmanager.TaskManager.register_task(self.fake_task_class)
            taskmanager.TaskManager.register_task(self.fake_task_class)

        events = [call.args[0] for call in publish_event.call_args_list]
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0], message.ObjectEvent)
        self.assertEqual(events[0].type, message.EventType.new)
        self.assertEqual(events[0].yeti_object.name, "FakeTask")

    def test_run_task(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        observables = list(Observable.list())
        self.assertEqual(len(observables), 0)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        observables = list(Observable.list())
        self.assertEqual(len(observables), 3)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed)
        self.assertIsNotNone(task.last_run)

    def test_run_disabled_task(self) -> None:
        self.fake_task_class._defaults["enabled"] = False
        taskmanager.TaskManager.register_task(self.fake_task_class)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        observables = list(Observable.list())
        self.assertEqual(len(observables), 0)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertFalse(task.enabled)
        self.assertEqual(task.status, TaskStatus.failed)
        self.assertEqual(task.status_message, "Task is disabled.")

    def test_failed_task(self) -> None:
        self.fake_task_class.run = mock.MagicMock(
            side_effect=Exception("Test exception")
        )
        taskmanager.TaskManager.register_task(self.fake_task_class)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.failed)
        self.assertEqual(task.status_message, "Test exception")

    def test_claim_is_exclusive(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None

        self.assertTrue(task.claim())
        self.assertFalse(task.claim())

        # A second in-memory copy of the same task must not get it either.
        concurrent = self.fake_task_class.find(name="FakeTask")
        assert concurrent is not None
        self.assertFalse(concurrent.claim())

    def test_claim_updates_memory_and_db(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertIsNone(task.started_at)

        self.assertTrue(task.claim())
        self.assertEqual(task.status, TaskStatus.running)
        self.assertIsNotNone(task.started_at)

        db_task = self.fake_task_class.find(name="FakeTask")
        assert db_task is not None
        self.assertEqual(db_task.status, TaskStatus.running)
        self.assertEqual(db_task.started_at, task.started_at)

    def test_claim_expired_lease_is_reclaimable(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None

        self.assertTrue(task.claim())
        # DATE_TIMESTAMP has millisecond resolution; wait so the first claim is
        # strictly older than the cutoff of a zero-length lease.
        time.sleep(0.002)
        # A zero-length lease: the claim above has already outlived it.
        self.assertTrue(task.claim(lease=datetime.timedelta(seconds=0)))

    def test_claim_default_lease_holds(self) -> None:
        """A fresh claim is not reclaimable under the default lease."""
        self.assertGreater(TASK_LEASE, datetime.timedelta(0))

        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None

        self.assertTrue(task.claim())
        self.assertFalse(task.claim())

    def test_run_task_already_running(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertTrue(task.claim())

        taskmanager.TaskManager.run_task("FakeTask", TaskParams())

        self.assertEqual(len(list(Observable.list())), 0)
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.running)

    def test_run_task_clears_started_at(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_task_class)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        task = self.fake_task_class.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed)
        self.assertIsNone(task.started_at)


class AnalyticsTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        self.observable1 = _observable.save(value="asd1.com")
        self.observable2 = _observable.save(value="asd2.com")
        self.observable3 = _observable.save(value="asd3.com")
        self.observable4 = _observable.save(value="8.8.8.8")

    def test_run_analytics_task(self):
        """Tests that the each function is called for each filtered observable."""
        mock_inner_each = mock.MagicMock()

        class FakeTask(AnalyticsTask):
            _defaults = {
                "frequency": datetime.timedelta(hours=1),
                "type": "analytics",
                "description": "Dummy analytics",
                "enabled": True,
            }

            acts_on: list[str] = ["hostname"]

            def each(self, observable):
                # Do nothing, except call the mock.
                mock_inner_each(observable.value)

        taskmanager.TaskManager.register_task(FakeTask)
        time.sleep(0.5)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        task = FakeTask.find(name="FakeTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed, task.status_message)
        self.assertIsNotNone(task.last_run)
        mock_inner_each.assert_has_calls(
            [
                mock.call(self.observable1.value),
                mock.call(self.observable2.value),
                mock.call(self.observable3.value),
            ],
            any_order=True,
        )
        self.assertEqual(mock_inner_each.call_count, 3)

    @mock.patch("core.schemas.task.now")
    def test_run_analytics_sets_last_analysis(self, mock_now):
        """Tests that the analytics will set the last_analysis field."""
        mock_now.return_value = datetime.datetime(1970, 1, 1)

        class FakeTask(AnalyticsTask):
            _defaults = {
                "frequency": datetime.timedelta(hours=1),
                "type": "analytics",
                "description": "Dummy analytics",
                "enabled": True,
            }

            acts_on: list[str] = ["ipv4"]

            def each(self, observable):
                pass

        taskmanager.TaskManager.register_task(FakeTask)
        time.sleep(0.5)
        taskmanager.TaskManager.run_task("FakeTask", TaskParams())
        db_observable = Observable.get(self.observable4.id)
        assert db_observable is not None
        self.assertEqual(
            db_observable.last_analysis, {"FakeTask": datetime.datetime(1970, 1, 1)}
        )


class OneShotTaskTest(unittest.TestCase):
    def setUp(self) -> None:
        class FakeOneShotTask(OneShotTask):
            # classvar
            _defaults = {
                "name": "FakeOneShotTask",
                "description": "Add fake metadata to hostname observable",
                "enabled": True,
            }

            acts_on: list[str] = ["hostname"]

            def each(self, observable):
                observable.add_context("test", {"test": "test"})

        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        self.fake_oneshot_task_class = FakeOneShotTask
        observable = _observable.save(value="asd1.com")
        observable.tag(["c2", "legit"])
        observable.save()

    def test_register_task(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_oneshot_task_class)
        task = taskmanager.TaskManager.get_task("FakeOneShotTask")
        self.assertEqual(task.name, "FakeOneShotTask")
        self.assertEqual(task.type, TaskType.oneshot)
        self.assertEqual(task.description, "Add fake metadata to hostname observable")
        self.assertIsNone(task.last_run)

    def test_registered_task_is_in_db(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_oneshot_task_class)
        task = Task.find(name="FakeOneShotTask")
        assert task is not None
        self.assertEqual(task.name, "FakeOneShotTask")
        self.assertEqual(task.type, TaskType.oneshot)
        self.assertEqual(task.description, "Add fake metadata to hostname observable")
        self.assertIsNone(task.last_run)

    def test_task_types(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_oneshot_task_class)
        task = taskmanager.TaskManager.get_task("FakeOneShotTask")
        tasks, total = Task.filter({"type": "oneshot"})
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].name, "FakeOneShotTask")
        self.assertIsInstance(tasks[0], Task)
        task = self.fake_oneshot_task_class.find(name="FakeOneShotTask")
        self.assertIsInstance(task, self.fake_oneshot_task_class)

    def test_run_oneshot_task_while_running(self) -> None:
        """Oneshot tasks act on a single object, so overlapping runs are fine.

        `status` lives on the task *definition*, not on the invocation, so a
        oneshot left in `running` by another invocation must not block this one.
        """
        taskmanager.TaskManager.register_task(self.fake_oneshot_task_class)
        task = self.fake_oneshot_task_class.find(name="FakeOneShotTask")
        assert task is not None
        task.status = TaskStatus.running
        task.save()

        taskmanager.TaskManager.run_task(
            "FakeOneShotTask", TaskParams(params={"value": "asd1.com"})
        )

        observable = Observable.find(value="asd1.com")
        self.assertEqual(observable.context, [{"source": "test", "test": "test"}])
        task = self.fake_oneshot_task_class.find(name="FakeOneShotTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed, task.status_message)

    def test_run_oneshot_task(self) -> None:
        taskmanager.TaskManager.register_task(self.fake_oneshot_task_class)
        taskmanager.TaskManager.run_task(
            "FakeOneShotTask", TaskParams(params={"value": "asd1.com"})
        )
        observable = Observable.find(value="asd1.com")
        self.assertEqual(observable.context, [{"source": "test", "test": "test"}])
        task = self.fake_oneshot_task_class.find(name="FakeOneShotTask")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed)
        self.assertIsNotNone(task.last_run)


class ExportTaskTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        self.observable1 = _observable.save(value="asd1.com", tags=["c2", "legit"])
        self.observable2 = _observable.save(value="asd2.com", tags=["c2"])
        self.observable3 = _observable.save(value="asd3.com", tags=["c2", "exclude"])
        self.observable4 = _observable.save(value="asd4.com", tags=["legit"])
        self.observable5 = _observable.save(value="asd5.com")
        self.observable6 = _observable.save(value="127.0.0.1")
        self.template = Template(name="RandomTemplate", template="<BLAH>").save()
        self.export_task = ExportTask(
            name="RandomExport",
            acts_on=["hostname"],
            template_name="RandomTemplate",
            enabled=True,
        ).save()
        taskmanager.TaskManager.register_task(ExportTask, task_name="RandomExport")

    def test_find_or_create_returns_existing_export(self) -> None:
        """ExportTask has no usable _defaults (template_name is required), so an
        existing export must be returned from the lookup without building a
        default instance first."""
        task = ExportTask.find_or_create("RandomExport")
        self.assertIsInstance(task, ExportTask)
        self.assertEqual(task.id, self.export_task.id)
        self.assertEqual(task.template_name, "RandomTemplate")

    @mock.patch(
        "core.clients.file_storage.classes.local_storage.LocalStorageClient.put_file"
    )
    @mock.patch("core.schemas.template.Template.render")
    def test_run_export_task(self, mock_render, mock_put_file):
        """Tests that the each function is called for each filtered observable."""
        taskmanager.TaskManager.run_task("RandomExport", TaskParams())
        task = ExportTask.find(name="RandomExport")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed, task.status_message)
        observable_list, _ = mock_render.call_args[0]
        filename, _ = mock_put_file.call_args[0]
        self.assertTrue(filename.endswith("randomexport"))
        self.assertEqual(len(observable_list), 4)

        self.assertEqual(observable_list[0].value, self.observable1.value)
        self.assertEqual(
            set([t.name for t in observable_list[0].tags]),
            set([t.name for t in self.observable1.tags]),
        )

        self.assertIsNotNone(task.last_run)

    @mock.patch(
        "core.clients.file_storage.classes.local_storage.LocalStorageClient.put_file"
    )
    def test_run_export_task_with_config_path(self, mock_put_file):
        """Tests that the each function is called for each filtered observable."""
        previous = yeti_config.get("system", "export_path")
        yeti_config.system.export_path = "/tmp"
        taskmanager.TaskManager.run_task("RandomExport", TaskParams())
        task = ExportTask.find(name="RandomExport")
        assert task is not None
        self.assertEqual(task.status, TaskStatus.completed, task.status_message)
        filename, _ = mock_put_file.call_args[0]
        self.assertEqual(filename, f"{task.id}_randomexport")
        yeti_config.system.export_path = previous

    def test_file_name_sanitizes_path_traversal(self):
        """Tests that ExportTask.file_name neutralizes path traversal attempts
        (GHSA-4q3w-w2g5-8wqq)."""
        task = ExportTask(
            name="../../../../../../etc/passwd",
            acts_on=["hostname"],
            template_name="RandomTemplate",
        )
        self.assertNotIn("/", task.file_name)
        self.assertNotIn("\\", task.file_name)
        self.assertEqual(task.file_name, ".._.._.._.._.._.._etc_passwd")

    def test_tag_filtering(self):
        """Tests that the tag filtering works as intended."""
        task = ExportTask.find(name="RandomExport")

        # We expect all tagged hostnames to be returned
        results = task.get_tagged_data(
            acts_on=["hostname"],
            include_tags=[],
            exclude_tags=[],
            ignore_tags=[],
            fresh_tags=True,
        )
        self.assertCountEqual(
            [r.value for r in results],
            ["asd1.com", "asd2.com", "asd3.com", "asd4.com"],
        )

        # We expect all hostnames that aren't tagged "c2"
        results = task.get_tagged_data(
            acts_on=["hostname"],
            include_tags=[],
            exclude_tags=["c2"],
            ignore_tags=[],
            fresh_tags=True,
        )
        self.assertEqual(results[0].value, "asd4.com")
        self.assertEqual(len(results), 1)

        # We expect all hostnames that are tagged "c2" but NOT "exclude"
        results = task.get_tagged_data(
            acts_on=["hostname"],
            include_tags=["c2"],
            exclude_tags=["exclude"],
            ignore_tags=[],
            fresh_tags=True,
        )
        self.assertEqual({r.value for r in results}, {"asd1.com", "asd2.com"})
        self.assertEqual(len(results), 2)

        # We expect all tagged hostnames, excpet if the only tag is "legit"
        results = task.get_tagged_data(
            acts_on=["hostname"],
            include_tags=[],
            exclude_tags=[],
            ignore_tags=["legit"],
            fresh_tags=True,
        )
        self.assertEqual(
            {r.value for r in results}, {"asd1.com", "asd2.com", "asd3.com"}
        )
        self.assertEqual(len(results), 3)
