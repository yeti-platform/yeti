import datetime
import logging
import sys
import time
import unittest
from typing import get_args

from fastapi.testclient import TestClient

from core import database_arango
from core.schemas import audit, entity
from core.schemas.user import UserSensitive
from core.web import webapp

client = TestClient(webapp.app)


class EntityTest(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

        user = UserSensitive(username="test", password="test", enabled=True).save()
        apikey = user.create_api_key("default")
        token_data = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": apikey}
        ).json()
        client.headers = {"Authorization": "Bearer " + token_data["access_token"]}
        self.entity1 = entity.ThreatActor(
            name="ta1", aliases=["badactor"], created=datetime.datetime(2020, 1, 1)
        ).save()
        self.entity1.tag(["ta1"])
        self.entity2 = entity.ThreatActor(name="bears").save()

        # allow for views to catch up
        time.sleep(0.5)

    def tearDown(self) -> None:
        database_arango.db.truncate()

    def test_new_entity(self):
        response = client.post(
            "/api/v2/entities/",
            json={"entity": {"name": "ta2", "type": "threat-actor"}},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["name"], "ta2")
        self.assertEqual(data["type"], "threat-actor")

    def test_add_context(self):
        response = client.post(
            f"/api/v2/entities/{self.entity1.id}/context",
            json={"source": "testSource", "context": {"test": "test"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [{"test": "test", "source": "testSource"}])

    def test_replace_context(self):
        self.entity1.add_context("testSource", {"test": "test"})
        response = client.put(
            f"/api/v2/entities/{self.entity1.id}/context",
            json={"context": [{"test2": "test2", "source": "blahSource"}]},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [{"test2": "test2", "source": "blahSource"}])

    def test_delete_context(self):
        self.entity1.add_context("testSource", {"test": "test"})
        response = client.post(
            f"/api/v2/entities/{self.entity1.id}/context/delete",
            json={"source": "testSource", "context": {"test": "test"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [])

    def test_get_entity(self):
        response = client.get(f"/api/v2/entities/{self.entity1.id}")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["name"], "ta1")
        self.assertEqual(data["type"], "threat-actor")

    def test_get_entity_by_name(self):
        response = client.get(
            "/api/v2/entities/",
            params={"name": "ta1", "type": "threat-actor"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["name"], "ta1")
        self.assertEqual(data["type"], "threat-actor")
        self.assertIn("ta1", [tag["name"] for tag in data["tags"]])

    def test_search_entities(self):
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {"name": "ta"}, "type": "threat-actor"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

        # Check tags
        self.assertEqual(len(data["entities"][0]["tags"]), 1, data)
        self.assertIn("ta1", [tag["name"] for tag in data["entities"][0]["tags"]])

    def test_get_multiple_entities(self):
        response = client.post(
            "/api/v2/entities/get/multiple",
            json={"names": ["ta1", "bears", "foo"], "page": 0, "count": 10},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 2)
        names = [e["name"] for e in data["entities"]]
        self.assertCountEqual(names, ["ta1", "bears"])

    def test_search_entities_tagged(self):
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {"name": "", "tags": ["ta1"]}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

        # Check tags
        self.assertEqual(len(data["entities"][0]["tags"]), 1, data)
        self.assertIn("ta1", [tag["name"] for tag in data["entities"][0]["tags"]])

    def test_search_entities_subfields(self):
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {"in__aliases": ["badactor"]}, "type": "threat-actor"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

    def test_search_entities_multiple_types(self):
        entity.AttackPattern(name="ttp1").save()
        entity.Malware(name="malware1").save()  # this won't show up
        time.sleep(1)
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {"type__in": ["threat-actor", "attack-pattern"]}},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 3)
        all_types = {e["type"] for e in data["entities"]}
        self.assertEqual(all_types, {"threat-actor", "attack-pattern"})

    def test_search_entities_mixed_types(self):
        """A search response keeps each item's type and type-specific fields."""
        entity.AttackPattern(name="ttp1", kill_chain_phases=["delivery"]).save()
        entity.Malware(name="malware1", family="bear").save()
        time.sleep(1)
        response = client.post("/api/v2/entities/search", json={"query": {}})
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        by_name = {e["name"]: e for e in data["entities"]}
        self.assertEqual(set(by_name), {"ta1", "bears", "ttp1", "malware1"}, data)
        self.assertEqual(by_name["ta1"]["type"], "threat-actor")
        self.assertEqual(by_name["ta1"]["aliases"], ["badactor"])
        self.assertEqual(by_name["ttp1"]["type"], "attack-pattern")
        self.assertEqual(by_name["ttp1"]["kill_chain_phases"], ["delivery"])
        self.assertEqual(by_name["malware1"]["type"], "malware")
        self.assertEqual(by_name["malware1"]["family"], "bear")

    def test_openapi_entity_list_is_discriminated(self):
        schemas = webapp.app.openapi()["components"]["schemas"]
        expected = {
            cls.model_fields["type"].default
            for cls in get_args(entity.EntityTypesRuntime)
        }
        items = schemas["EntitySearchResponse"]["properties"]["entities"]["items"]
        self.assertEqual(items["discriminator"]["propertyName"], "type")
        self.assertEqual(set(items["discriminator"]["mapping"]), expected)
        self.assertEqual(len(items["oneOf"]), len(expected))

    def test_search_entities_by_alias(self):
        response = client.post(
            "/api/v2/entities/search",
            json={
                "query": {"name": "bad"},
                "type": "threat-actor",
                "filter_aliases": [["aliases", "list"]],
            },
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

    def test_search_entities_with_creation_date(self):
        response = client.post(
            "/api/v2/entities/search",
            json={
                "query": {"created": "<2020-01-02"},
                "type": "threat-actor",
            },
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

        response = client.post(
            "/api/v2/entities/search",
            json={
                "query": {"created": ">2020-01-03"},
                "type": "threat-actor",
            },
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        # self.entity2 is created with a default timestamp of now(), so should
        # be the only threat-actor entity captured with this filter.
        self.assertEqual(len(data["entities"]), 1, data)
        self.assertEqual(data["entities"][0]["name"], "bears")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

    def test_new_entity_with_tag(self):
        response = client.post(
            "/api/v2/entities/",
            json={
                "entity": {"name": "ta2", "type": "threat-actor"},
                "tags": ["hacker"],
            },
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["name"], "ta2")
        self.assertIn("hacker", [tag["name"] for tag in data["tags"]], data["tags"])

    def test_tag_entity(self):
        """Tests that an entity gets tagged and tags are generated."""
        response = client.post(
            "/api/v2/entities/tag",
            json={"ids": [self.entity1.id], "tags": ["hacker"]},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["tagged"], 1)
        self.assertIn("hacker", data["tags"][self.entity1.extended_id], data)

    def test_patch_entity_rename_collision_returns_409(self):
        other = client.post(
            "/api/v2/entities/",
            json={"entity": {"name": "cozy-bear", "type": "threat-actor"}},
        ).json()
        response = client.patch(
            f"/api/v2/entities/{other['id']}",
            json={"entity": {"name": self.entity1.name, "type": "threat-actor"}},
        )
        self.assertEqual(response.status_code, 409, response.text)

    def test_search_entities_by_tag(self):
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {"tags": ["ta1"]}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["entities"][0]["name"], "ta1")
        self.assertEqual(data["entities"][0]["type"], "threat-actor")

    def test_search_entities_by_tag_pattern(self):
        """`tags__any` and `tags__all` take LIKE patterns, matched tag by tag."""
        for name, tags in (
            ("emotet", ["banker", "loader"]),
            ("redline", ["stealer"]),
            ("rclone", ["exfiltration"]),
            ("njrat", ["rat"]),
            ("snake", ["a_b"]),
            ("camel", ["axb"]),
        ):
            entity.Malware(name=name).save().tag(tags)
        time.sleep(0.5)

        everything = {"ta1", "bears", "emotet", "redline", "rclone", "njrat"}
        everything |= {"snake", "camel"}
        cases = (
            ("tags__any", ["%load%"], {"emotet"}),
            ("tags__any", ["%LOAD%"], {"emotet"}),
            ("tags__any", ["%bank%", "%steal%"], {"emotet", "redline"}),
            ("tags__all", ["%bank%", "%load%"], {"emotet"}),
            ("tags__all", ["%bank%", "%steal%"], set()),
            ("tags__any", ["%rat%"], {"njrat", "rclone"}),
            ("tags__any", ["rat"], {"njrat"}),
            ("tags__any", ["load%"], {"emotet"}),
            ("tags__any", ["%a\\_b%"], {"snake"}),
            ("tags__any", "%load%", {"emotet"}),
            ("tags__any", ["%nomatch%"], set()),
            ("tags__any", [], everything),
            ("tags__all", [], everything),
        )
        for key, value, expected in cases:
            with self.subTest(key=key, value=value):
                response = client.post(
                    "/api/v2/entities/search", json={"query": {key: value}}
                )
                data = response.json()
                self.assertEqual(response.status_code, 200, data)
                self.assertEqual({e["name"] for e in data["entities"]}, expected)
                self.assertEqual(data["total"], len(expected))

    def test_search_entities_combines_tag_patterns(self):
        """The patterns narrow the other conditions of the query."""
        entity.Malware(name="emotet", family="trojan").save().tag(["banker"])
        entity.Malware(name="dridex", family="trojan").save().tag(["banker", "old"])
        time.sleep(0.5)
        response = client.post(
            "/api/v2/entities/search",
            json={
                "query": {
                    "name": "e",
                    "family~": "TROJ",
                    "tags__any": ["%bank%"],
                    "tags__all": ["%old%"],
                },
                "type": "malware",
            },
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual([e["name"] for e in data["entities"]], ["dridex"])

    def test_search_entities_unfiltered_total(self):
        """An empty query (the UI's list page, with link counts) returns the
        collection count as total, with and without a page offset."""
        self.entity1.link_to(self.entity2, "related-to", "")
        entity.Malware(name="mal1").save()
        time.sleep(0.5)
        response = client.post(
            "/api/v2/entities/search",
            json={"query": {}, "sorting": [["name", True]], "page": 0, "count": 2},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 2)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["entities"][0]["name"], "bears")

        response = client.post(
            "/api/v2/entities/search",
            json={"query": {}, "sorting": [["name", True]], "page": 1, "count": 2},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(len(data["entities"]), 1)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["entities"][0]["name"], "ta1")

    def test_patch_entity(self):
        """Tests that an entity gets patched."""
        response = client.patch(
            f"/api/v2/entities/{self.entity1.id}",
            json={"entity": {"name": "ta2", "type": "threat-actor"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["name"], "ta2")
        self.assertEqual(data["type"], "threat-actor")

    def test_patch_entity_type_mismatch(self):
        """Tests that an entity gets patched."""
        response = client.patch(
            f"/api/v2/entities/{self.entity1.id}",
            json={"entity": {"name": "ta2", "type": "malware"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 400, data)
        self.assertEqual(
            data["detail"],
            f"Entity {self.entity1.id} type mismatch. Provided 'malware'. Expected 'threat-actor'",
        )

    def test_delete_entity(self):
        """Tests that an entity gets deleted."""
        response = client.delete(f"/api/v2/entities/{self.entity1.id}")
        self.assertEqual(response.status_code, 200)
        response = client.get(f"/api/v2/entities/{self.entity1.id}")
        self.assertEqual(response.status_code, 404)
