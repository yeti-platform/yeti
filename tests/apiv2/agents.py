import logging
import sys
import unittest
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from core import database_arango
from core.schemas.user import UserSensitive
from core.web import webapp

client = TestClient(webapp.app)


def _mock_streaming_client(mock_client_cls, chunks=(b"data: {}\n\n",)):
    """Wires up httpx.AsyncClient(...).stream(...) for the chat proxy.

    Both are context managers, but only the client's is async: `stream()` is
    called synchronously and returns the async one, so an AsyncMock in that
    position yields an un-awaited coroutine rather than a response.

    Returns the mock standing in for the client, whose `stream` records the call.
    """

    async def aiter_bytes():
        for chunk in chunks:
            yield chunk

    response = mock.Mock()
    response.aiter_bytes = aiter_bytes

    streamed = mock.AsyncMock()
    streamed.__aenter__.return_value = response

    client_mock = mock.Mock()
    client_mock.stream = mock.Mock(return_value=streamed)

    mock_client_cls.return_value = mock.AsyncMock()
    mock_client_cls.return_value.__aenter__.return_value = client_mock
    return client_mock


class AgentsProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

        self.user = UserSensitive(username="test", password="test", enabled=True).save()
        apikey = self.user.create_api_key("default")
        token_data = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": apikey}
        ).json()
        client.headers = {"Authorization": "Bearer " + token_data["access_token"]}

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_list_sessions_forwards_create_time_and_title(self, mock_client_cls):
        """The proxy's ADKSession model must not silently drop fields the
        agent service sends -- createTime/title used to vanish here even
        though the agent service already returned them, because this
        model didn't declare them.
        """
        mock_response = mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {
                "id": "session-1",
                "appName": "yeti_agents",
                "userId": "test",
                "lastUpdateTime": 100.0,
                "createTime": 90.0,
                "title": "What can you tell me about Sandworm Team?",
            }
        ]
        mock_client_cls.return_value.__enter__.return_value.get.return_value = (
            mock_response
        )

        response = client.get("/api/v2/agents/sessions")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()

        self.assertEqual(data[0]["createTime"], 90.0)
        self.assertEqual(data[0]["title"], "What can you tell me about Sandworm Team?")

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_list_sessions_tolerates_missing_create_time_and_title(
        self, mock_client_cls
    ):
        """Older sessions predating this feature have no metadata recorded
        for them -- the proxy must not choke on their absence.
        """
        mock_response = mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {
                "id": "session-1",
                "appName": "yeti_agents",
                "userId": "test",
                "lastUpdateTime": 100.0,
            }
        ]
        mock_client_cls.return_value.__enter__.return_value.get.return_value = (
            mock_response
        )

        response = client.get("/api/v2/agents/sessions")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()

        self.assertIsNone(data[0]["createTime"])
        self.assertIsNone(data[0]["title"])

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_list_sessions_forwards_model_and_persona(self, mock_client_cls):
        """Same failure as createTime/title, hit again when the model picker
        shipped: the UI restores what a session was answered with by reading
        these back, and an undeclared field never arrives."""
        mock_response = mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {
                "id": "session-1",
                "appName": "yeti_agents",
                "userId": "test",
                "lastUpdateTime": 100.0,
                "createTime": 90.0,
                "model": "gemini-3.7-flash",
                "persona": "SOC analyst",
            }
        ]
        mock_client_cls.return_value.__enter__.return_value.get.return_value = (
            mock_response
        )

        response = client.get("/api/v2/agents/sessions")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()

        self.assertEqual(data[0]["model"], "gemini-3.7-flash")
        self.assertEqual(data[0]["persona"], "SOC analyst")

    @mock.patch("core.web.apiv2.agents.httpx.AsyncClient")
    def test_stream_forwards_the_selected_persona(self, mock_client_cls):
        """The payload is rebuilt field by field rather than forwarded, so a
        field the UI sends reaches the agent service only if named here."""
        agent_service = _mock_streaming_client(mock_client_cls)

        response = client.post(
            "/api/v2/agents/stream",
            json={"session_id": "s1", "text": "hello", "persona": "SOC analyst"},
        )
        self.assertEqual(response.status_code, 200, response.text)

        sent = agent_service.stream.call_args.kwargs["json"]
        self.assertEqual(sent["persona"], "SOC analyst")
        # user_id comes from the authenticated user's id, never from the body.
        self.assertEqual(sent["user_id"], self.user.id)

    @mock.patch("core.web.apiv2.agents.httpx.AsyncClient")
    def test_stream_cannot_be_told_which_user_it_is(self, mock_client_cls):
        """Naming user_id in the body must not reach the agent service, or a
        caller could read another user's sessions."""
        agent_service = _mock_streaming_client(mock_client_cls)

        response = client.post(
            "/api/v2/agents/stream",
            json={"session_id": "s1", "text": "hi", "user_id": "someone-else"},
        )
        self.assertEqual(response.status_code, 200, response.text)

        sent = agent_service.stream.call_args.kwargs["json"]
        self.assertEqual(sent["user_id"], self.user.id)

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_sessions_keyed_by_user_id_not_username(self, mock_client_cls):
        """Session proxy routes must address the agent service by user.id so a
        recreated username does not inherit a deleted user's chat history."""
        mock_response = mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = []
        mock_get = mock_client_cls.return_value.__enter__.return_value.get
        mock_get.return_value = mock_response

        res = client.get("/api/v2/agents/sessions")
        self.assertEqual(res.status_code, 200, res.text)
        called_url = mock_get.call_args.args[0]
        self.assertTrue(called_url.endswith(f"/sessions/{self.user.id}"), called_url)

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_list_tools_forwards_names_and_descriptions(self, mock_client_cls):
        """The persona editor offers these as the tool names this build
        implements, so a description dropped here would leave the name
        unexplained rather than merely undocumented."""
        mock_response = mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "tools": [
                {"name": "semantic_search", "description": "Searches Yeti by meaning."}
            ]
        }
        mock_client_cls.return_value.__enter__.return_value.get.return_value = (
            mock_response
        )

        response = client.get("/api/v2/agents/tools")
        self.assertEqual(response.status_code, 200, response.text)

        tools = response.json()["tools"]
        self.assertEqual(tools[0]["name"], "semantic_search")
        self.assertEqual(tools[0]["description"], "Searches Yeti by meaning.")


class AgentsUnavailableTest(unittest.TestCase):
    """What the proxies answer when the agent service is not running at all."""

    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

        self.user = UserSensitive(username="test", password="test", enabled=True).save()
        apikey = self.user.create_api_key("default")
        token_data = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": apikey}
        ).json()
        client.headers = {"Authorization": "Bearer " + token_data["access_token"]}

    def _refuse_connections(self, mock_client_cls):
        http_client = mock_client_cls.return_value.__enter__.return_value
        http_client.get.side_effect = httpx.ConnectError("Connection refused")
        http_client.delete.side_effect = httpx.ConnectError("Connection refused")

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_models_answer_503_when_the_service_is_down(self, mock_client_cls):
        self._refuse_connections(mock_client_cls)
        response = client.get("/api/v2/agents/models")
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("Agent service unavailable", response.json()["detail"])

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_tools_answer_503_when_the_service_is_down(self, mock_client_cls):
        self._refuse_connections(mock_client_cls)
        response = client.get("/api/v2/agents/tools")
        self.assertEqual(response.status_code, 503, response.text)

    @mock.patch("core.web.apiv2.agents.httpx.Client")
    def test_sessions_answer_503_when_the_service_is_down(self, mock_client_cls):
        self._refuse_connections(mock_client_cls)
        self.assertEqual(client.get("/api/v2/agents/sessions").status_code, 503)
        self.assertEqual(client.get("/api/v2/agents/sessions/abc").status_code, 503)
        self.assertEqual(client.delete("/api/v2/agents/sessions/abc").status_code, 503)
