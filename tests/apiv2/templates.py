import json
import logging
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from core import database_arango
from core.schemas.observable import Observable
from core.schemas.observables import hostname, ipv4
from core.schemas.template import Template
from core.schemas.user import UserSensitive
from core.web import webapp

client = TestClient(webapp.app)

TEST_TEMPLATE = """<blah>
{% for obs in data %}{{ obs.value }}
{% endfor %}
</blah>
"""


class TemplateTest(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        self.addCleanup(logging.disable, logging.NOTSET)

        self.temp_template_path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            mock.patch.dict(
                os.environ,
                {"YETI_SYSTEM_TEMPLATE_DIR": str(self.temp_template_path)},
            )
        )

        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

        user = UserSensitive(username="test", password="test", enabled=True).save()
        apikey = user.create_api_key("default")
        token_data = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": apikey}
        ).json()
        client.headers = {"Authorization": "Bearer " + token_data["access_token"]}

        Template(name="FakeTemplate", template=TEST_TEMPLATE).save()
        for i in range(0, 100):
            Template(name=f"template_blah_{i:02}", template=f"fake_template_{i}").save()

    def test_search_template(self):
        response = client.post("/api/v2/templates/search", json={"name": "Fake"})
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["templates"][0]["name"], "FakeTemplate")
        self.assertEqual(data["total"], 1)

    def test_pagination(self):
        response = client.post("/api/v2/templates/search", json={"name": "blah"})
        data = response.json()

        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["templates"]), 50)
        self.assertEqual(data["templates"][0]["name"], "template_blah_00")
        self.assertEqual(data["templates"][49]["name"], "template_blah_49")
        self.assertEqual(data["total"], 100)

        response = client.post(
            "/api/v2/templates/search", json={"name": "blah", "page": 3, "count": 5}
        )
        data = response.json()
        self.assertEqual(len(data["templates"]), 5)
        self.assertEqual(data["templates"][0]["name"], "template_blah_15")
        self.assertEqual(data["templates"][4]["name"], "template_blah_19")

    def test_render_template_by_obs_ids(self):
        ipv4.IPv4(value="1.1.1.1").save()
        ipv4.IPv4(value="2.2.2.2").save()
        ipv4.IPv4(value="3.3.3.3").save()
        response = client.post(
            "/api/v2/templates/render",
            json={
                "template_name": "FakeTemplate",
                "observable_ids": [o.id for o in Observable.list()],
            },
        )
        data = response.text
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(
            response.headers["Content-Disposition"],
            "attachment; filename=FakeTemplate.txt",
        )
        self.assertEqual(data, "<blah>\n1.1.1.1\n2.2.2.2\n3.3.3.3\n\n</blah>\n")

    def test_render_template_by_search(self):
        hostname.Hostname(value="yeti1.com").save()
        hostname.Hostname(value="yeti2.com").save()
        hostname.Hostname(value="yeti3.com").save()
        hostname.Hostname(value="hacker.com").save()

        time.sleep(1)
        response = client.post(
            "/api/v2/templates/render",
            json={"template_name": "FakeTemplate", "search_query": "yeti"},
        )
        data = response.text
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(
            response.headers["Content-Disposition"],
            "attachment; filename=FakeTemplate.txt",
        )
        self.assertEqual(data, "<blah>\nyeti3.com\nyeti2.com\nyeti1.com\n\n</blah>\n")

    def test_render_nonexistent(self):
        response = client.post(
            "/api/v2/templates/render",
            json={"template_name": "NotExist", "search_query": "yeti"},
        )
        data = response.text
        self.assertEqual(response.status_code, 404, data)
        self.assertEqual(json.loads(data), {"detail": "Template NotExist not found."})

    def test_template_path_traversal_rejected(self):
        from core.config.config import yeti_config

        obs = ipv4.IPv4(value="9.9.9.9").save()
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            secret_file = root / "secret.jinja2"
            secret_file.write_text("TOPSECRET {{ 7 * 7 }}")
            template_dir = root / "templates"
            template_dir.mkdir()
            (template_dir / "ok.jinja2").write_text("OK")
            (template_dir / "escape_link.jinja2").symlink_to(secret_file)

            orig_get = yeti_config.get

            def fake_get(section, key=None, default=None):
                if section == "system" and key == "template_dir":
                    return str(template_dir)
                return orig_get(section, key, default)

            with mock.patch.object(yeti_config, "get", side_effect=fake_get):
                self.assertIsNone(Template.find("../secret"))
                self.assertIsNone(Template.find("escape_link"))
                with self.assertRaises(ValueError):
                    Template(name="../pwn", template="x").save()
                with self.assertRaises(ValueError):
                    Template(name="../secret", template="x").delete()
                self.assertTrue(secret_file.exists())

                res = client.post(
                    "/api/v2/templates/render",
                    json={"template_name": "../secret", "observable_ids": [obs.id]},
                )
                self.assertEqual(res.status_code, 404, res.text)
                self.assertNotIn("TOPSECRET", res.text)

                search_res = client.post("/api/v2/templates/search", json={"name": ""})
                self.assertEqual(search_res.status_code, 200, search_res.text)
                names = [t["name"] for t in search_res.json()["templates"]]
                self.assertEqual(names, ["ok"])

                traversal_search = client.post(
                    "/api/v2/templates/search", json={"name": "../secret"}
                )
                self.assertEqual(traversal_search.status_code, 200)
                self.assertEqual(traversal_search.json()["templates"], [])

                Template(name="ok", template="OK").delete()
                self.assertFalse((template_dir / "ok.jinja2").exists())
