import json
import logging
import sys
import time
import unittest
from typing import get_args
from unittest import mock

from fastapi.testclient import TestClient

from core import database_arango
from core.schemas import indicator
from core.schemas.indicator import Indicator
from core.schemas.user import UserSensitive
from core.web import webapp

client = TestClient(webapp.app)


class IndicatorTest(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        # database_arango.db.create_views(testing=True)

        user = UserSensitive(username="test", password="test", enabled=True).save()
        apikey = user.create_api_key("default")
        token_data = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": apikey}
        ).json()
        client.headers = {"Authorization": "Bearer " + token_data["access_token"]}
        self.indicator1 = indicator.Regex(
            name="hex",
            pattern="[0-9a-f]",
            location="filesystem",
            diamond=indicator.DiamondModel.capability,
        ).save()
        self.indicator1.tag(["hextag"])
        self.indicator2 = indicator.Regex(
            name="localhost",
            pattern="127.0.0.1",
            location="network",
            diamond=indicator.DiamondModel.infrastructure,
        ).save()

        # allow for views to catch up
        time.sleep(1)

    def test_new_indicator(self):
        indicator_dict = {
            "name": "otherRegex",
            "type": "regex",
            "pattern": "[0-9a-f]",
            "location": "filesystem",
            "diamond": "capability",
        }
        response = client.post(
            "/api/v2/indicators/",
            json={"indicator": indicator_dict},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["name"], "otherRegex")
        self.assertEqual(data["type"], "regex")

    def test_regex_whose_pattern_parses_as_a_yaml_scalar(self):
        """A regex indicator is returned as a regex, without the response being
        tried against every other indicator type: a forensic artifact's
        validator used to crash on these patterns, so every read was a 500."""
        for pattern in ("12345", "true", "1.5"):
            with self.subTest(pattern=pattern):
                response = client.post(
                    "/api/v2/indicators/",
                    json={
                        "indicator": {
                            "name": f"digits-{pattern}",
                            "type": "regex",
                            "pattern": pattern,
                            "diamond": "capability",
                        }
                    },
                )
                self.assertEqual(response.status_code, 200, response.text)
                indicator_id = response.json()["id"]

                response = client.get(f"/api/v2/indicators/{indicator_id}")
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["pattern"], pattern)

    def test_forensic_artifact_with_malformed_yaml_is_rejected(self):
        for pattern in ("12345", "- 1", "name: x\ndoc: d\nsources:\n- 5"):
            with self.subTest(pattern=pattern):
                response = client.post(
                    "/api/v2/indicators/",
                    json={
                        "indicator": {
                            "name": "bad-artifact",
                            "type": "forensicartifact",
                            "pattern": pattern,
                            "diamond": "victim",
                        }
                    },
                )
                self.assertEqual(response.status_code, 422, response.text)
                self.assertIn("Invalid ForensicArtifact YAML", response.text)

    def test_add_context(self):
        response = client.post(
            f"/api/v2/indicators/{self.indicator1.id}/context",
            json={"source": "testSource", "context": {"test": "test"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [{"test": "test", "source": "testSource"}])

    def test_replace_context(self):
        self.indicator1.add_context("testSource", {"test": "test"})
        response = client.put(
            f"/api/v2/indicators/{self.indicator1.id}/context",
            json={"context": [{"test2": "test2", "source": "blahSource"}]},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [{"test2": "test2", "source": "blahSource"}])

    def test_delete_context(self):
        self.indicator1.add_context("testSource", {"test": "test"})
        response = client.post(
            f"/api/v2/indicators/{self.indicator1.id}/context/delete",
            json={"source": "testSource", "context": {"test": "test"}},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["context"], [])

    def test_get_indicator(self):
        response = client.get(f"/api/v2/indicators/{self.indicator1.id}")
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["name"], "hex")
        self.assertEqual(data["type"], "regex")

    def test_get_indicator_by_name(self):
        response = client.get(
            "/api/v2/indicators/",
            params={"name": "hex", "type": "regex"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["name"], "hex")
        self.assertEqual(data["type"], "regex")
        self.assertIn("hextag", [tag["name"] for tag in data["tags"]])

    def test_search_indicators(self):
        response = client.post(
            "/api/v2/indicators/search", json={"query": {"name": "he"}, "type": "regex"}
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data["indicators"]), 1)
        self.assertEqual(data["indicators"][0]["name"], "hex")
        self.assertEqual(data["indicators"][0]["type"], "regex")

        # check tag
        self.assertEqual(len(data["indicators"][0]["tags"]), 1)
        self.assertIn("hextag", [tag["name"] for tag in data["indicators"][0]["tags"]])

    def test_search_indicators_mixed_types(self):
        """A search response keeps each item's type and type-specific fields."""
        indicator.Query(
            name="shodan c2",
            pattern="port:4444",
            location="network",
            diamond=indicator.DiamondModel.infrastructure,
            query_type="shodan",
        ).save()
        time.sleep(1)
        response = client.post("/api/v2/indicators/search", json={"query": {}})
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        by_name = {i["name"]: i for i in data["indicators"]}
        self.assertEqual(set(by_name), {"hex", "localhost", "shodan c2"}, data)
        self.assertEqual(by_name["hex"]["type"], "regex")
        self.assertEqual(by_name["hex"]["pattern"], "[0-9a-f]")
        self.assertEqual(by_name["shodan c2"]["type"], "query")
        self.assertEqual(by_name["shodan c2"]["query_type"], "shodan")

    def test_openapi_indicator_list_is_discriminated(self):
        schemas = webapp.app.openapi()["components"]["schemas"]
        expected = {
            cls.model_fields["type"].default
            for cls in get_args(indicator.IndicatorTypesRuntime)
        }
        items = schemas["IndicatorSearchResponse"]["properties"]["indicators"]["items"]
        self.assertEqual(items["discriminator"]["propertyName"], "type")
        self.assertEqual(set(items["discriminator"]["mapping"]), expected)
        self.assertEqual(len(items["oneOf"]), len(expected))

    def test_search_indicators_requests_link_counts(self):
        """Indicator search should request aggregated link counts from
        filter(), matching entity's existing behavior."""
        with mock.patch.object(
            Indicator, "filter", return_value=([], 0)
        ) as mock_filter:
            response = client.post(
                "/api/v2/indicators/search", json={"query": {"name": "he"}}
            )
        self.assertEqual(response.status_code, 200)
        mock_filter.assert_called_once()
        self.assertTrue(mock_filter.call_args.kwargs.get("links_count"))

    def test_get_multiple_indicators(self):
        response = client.post(
            "/api/v2/indicators/get/multiple",
            json={"names": ["hex", "localhost", "foo"], "page": 0, "count": 10},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data["indicators"]), 2)
        names = [indicator["name"] for indicator in data["indicators"]]
        self.assertCountEqual(names, ["hex", "localhost"])

    def test_get_multiple_indicators_requests_link_counts(self):
        """get/multiple should also request aggregated link counts,
        matching entity's existing behavior."""
        with mock.patch.object(
            Indicator, "filter", return_value=([], 0)
        ) as mock_filter:
            response = client.post(
                "/api/v2/indicators/get/multiple", json={"names": ["hex"]}
            )
        self.assertEqual(response.status_code, 200)
        mock_filter.assert_called_once()
        self.assertTrue(mock_filter.call_args.kwargs.get("links_count"))

    def test_search_indicators_tagged(self):
        response = client.post(
            "/api/v2/indicators/search",
            json={"query": {"name": "", "tags": ["hextag"]}, "type": "regex"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data["indicators"]), 1)
        self.assertEqual(data["indicators"][0]["name"], "hex")
        self.assertEqual(data["indicators"][0]["type"], "regex")

    def test_search_indicators_by_relevant_tag_pattern(self):
        self.indicator1.relevant_tags = ["Emotet", "loader", "Café"]
        self.indicator1.save()
        self.indicator2.relevant_tags = ["ransomware"]
        self.indicator2.save()
        time.sleep(1)

        cases = (
            ("relevant_tags__any", ["%LOAD%"], {"hex"}),
            ("relevant_tags__any", ["%emo%", "%ransom%"], {"hex", "localhost"}),
            ("relevant_tags__all", ["%emo%", "%load%"], {"hex"}),
            ("relevant_tags__all", ["%emo%", "%ransom%"], set()),
            ("relevant_tags__any", ["emotet"], {"hex"}),
            ("relevant_tags__any", ["%CAFÉ%"], {"hex"}),
            ("relevant_tags", ["load"], set()),
            ("relevant_tags", ["loader", "ransomware"], {"hex", "localhost"}),
        )
        for key, value, expected in cases:
            with self.subTest(key=key, value=value):
                response = client.post(
                    "/api/v2/indicators/search", json={"query": {key: value}}
                )
                data = response.json()
                self.assertEqual(response.status_code, 200, data)
                self.assertEqual({i["name"] for i in data["indicators"]}, expected)

    def test_search_indicators_subfields(self):
        response = client.post(
            "/api/v2/indicators/search",
            json={"query": {"location": "filesystem"}, "type": "regex"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data["indicators"]), 1)
        self.assertEqual(data["indicators"][0]["name"], "hex")
        self.assertEqual(data["indicators"][0]["type"], "regex")

    def test_search_indicators_by_alias(self):
        indicator.Query(
            name="query1",
            pattern="SELECT * FROM table",
            location="database",
            target_systems=["mysql"],
            query_type="sql",
            diamond=indicator.DiamondModel.capability,
        ).save()
        time.sleep(1)
        response = client.post(
            "/api/v2/indicators/search",
            json={
                "query": {"name": "mys"},
                "type": "query",
                "filter_aliases": [["target_systems", "list"]],
            },
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data["indicators"]), 1)
        self.assertEqual(data["indicators"][0]["name"], "query1")

    def test_delete_indicator(self):
        response = client.delete(f"/api/v2/indicators/{self.indicator1.id}")
        self.assertEqual(response.status_code, 200)
        response = client.get(f"/api/v2/indicators/{self.indicator1.id}")
        self.assertEqual(response.status_code, 404)

    def test_delete_indicator_unknown_id(self):
        response = client.delete("/api/v2/indicators/doesnotexist")
        self.assertEqual(response.status_code, 404)
        data = response.json()
        self.assertIn("doesnotexist", data["detail"])

    def test_patch_indicator(self):
        self.indicator1.pattern = "blah"
        dump = self.indicator1.model_dump_json()
        response = client.patch(
            f"/api/v2/indicators/{self.indicator1.id}",
            json={"indicator": json.loads(dump)},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["pattern"], "blah")
        self.assertEqual(data["type"], "regex")

    def test_patch_indicator_type_mismatch_and_rename_collision(self):
        mismatch = client.patch(
            f"/api/v2/indicators/{self.indicator1.id}",
            json={
                "indicator": {
                    "name": self.indicator1.name,
                    "type": "query",
                    "pattern": "SELECT 1",
                    "location": "db",
                    "query_type": "sql",
                    "diamond": "capability",
                }
            },
        )
        self.assertEqual(mismatch.status_code, 400, mismatch.text)

        other = indicator.Regex(
            name="other-regex",
            pattern="abc",
            diamond=indicator.DiamondModel.capability,
        ).save()
        collision = client.patch(
            f"/api/v2/indicators/{other.id}",
            json={
                "indicator": {
                    "name": self.indicator1.name,
                    "type": "regex",
                    "pattern": "abc",
                    "diamond": "capability",
                }
            },
        )
        self.assertEqual(collision.status_code, 409, collision.text)

    def test_bad_regex(self):
        indicator_dict = {
            "name": "badRegex",
            "type": "regex",
            "pattern": "[0-9a-f",
            "location": "filesystem",
            "diamond": "capability",
        }
        response = client.post(
            "/api/v2/indicators/",
            json={"indicator": indicator_dict},
        )
        self.assertEqual(response.status_code, 422)
        data = response.json()
        self.assertIn("Value error, Invalid regex pattern", data["detail"][0]["msg"])

    def test_bad_yara(self):
        indicator_dict = {
            "type": "yara",
            "pattern": "rule test {",
            "location": "filesystem",
            "diamond": "capability",
        }
        response = client.post(
            "/api/v2/indicators/",
            json={"indicator": indicator_dict},
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertIn(
            "No valid Yara rules found in the rule body", data["detail"]["description"]
        )

    def test_bad_yara_graceful_failure(self):
        indicator_dict = {
            "type": "yara",
            "pattern": 'rule test { strings: $a = "test" condition: $a and MissingRule and OtherMissingRule }',
            "location": "filesystem",
            "diamond": "victim",
        }
        response = client.post(
            "/api/v2/indicators/",
            json={"indicator": indicator_dict},
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertCountEqual(
            data["detail"]["meta"]["missing_dependencies"],
            ["MissingRule", "OtherMissingRule"],
        )
        self.assertEqual(
            data["detail"]["description"],
            "Missing dependency when creating Yara rule",
        )

    def test_new_yara(self):
        indicator_dict = {
            "type": "yara",
            "pattern": 'rule test { strings: $a = "test" condition: $a }',
            "location": "filesystem",
            "diamond": "capability",
        }
        response = client.post(
            "/api/v2/indicators/",
            json={"indicator": indicator_dict},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["name"], "test")
        self.assertEqual(data["type"], "yara")

    def test_yara_bundle_with_overlays(self):
        yara = indicator.Yara(
            name="testoverlay",
            pattern='rule testoverlay { meta: foo = "bar" score= 0 strings: $a = "test" condition: $a }',
            location="filesystem",
            diamond=indicator.DiamondModel.capability,
        ).save()

        yara.add_context("testOverlay", {"foo": "baz", "score": 99})

        response = client.post(
            "/api/v2/indicators/yara/bundle",
            json={"ids": [yara.id], "overlays": ["testOverlay"]},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        data = data["bundle"]
        self.assertEqual(
            data,
            'rule testoverlay\n{\n\tmeta:\n\t\tfoo = "baz"\n\t\tscore = 99\n\n\tstrings:\n\t\t$a = "test"\n\n\tcondition:\n\t\t$a\n}\n',
        )
