import datetime
import logging
import sys
import unittest
from unittest import mock

import httpx
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
from joserfc.errors import InvalidClaimError

from core import database_arango
from core.config.config import yeti_config
from core.schemas import rbac, roles
from core.schemas.user import UserSensitive
from core.web import webapp
from core.web.apiv2 import auth

SKIP_TESTS = not yeti_config.get("auth", "enabled")

client = TestClient(webapp.app)


class AuthTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        logging.disable(sys.maxsize)
        auth.YETI_AUTH = True
        auth.AUTH_MODULE = "local"

        database_arango.db.connect(database="yeti_test")
        cls.user1 = UserSensitive(username="tomchop")
        cls.user1.set_password("test")
        cls.user1.save()
        cls.user1_apikey = cls.user1.create_api_key("default")

        cls.user2 = UserSensitive(username="test", enabled=False)
        cls.user2.set_password("test")
        cls.user2.save()
        cls.user2_apikey = cls.user2.create_api_key("default")

    @classmethod
    def tearDownClass(cls) -> None:
        database_arango.db.truncate()
        auth.YETI_AUTH = False

    def test_login(self) -> None:
        response = client.post(
            "/api/v2/auth/token", data={"username": "tomchop", "password": "test"}
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["token_type"], "bearer")
        # test that cookie is also set
        self.assertIn("set-cookie", response.headers)
        self.assertIn("yeti_session", response.headers["set-cookie"])
        self.assertIn(data["access_token"], response.headers["set-cookie"])

    def test_login_nonexistent(self) -> None:
        response = client.post(
            "/api/v2/auth/token", data={"username": "nope", "password": "test"}
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertEqual(data["detail"], "Incorrect username or password")

    def test_login_disabled(self) -> None:
        response = client.post(
            "/api/v2/auth/token", data={"username": "test", "password": "test"}
        )
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertEqual(
            data["detail"], "User account disabled. Please contact your server admin."
        )

    def test_cookie_auth(self) -> None:
        response = client.post(
            "/api/v2/auth/token", data={"username": "tomchop", "password": "test"}
        )
        data = response.json()
        token = data["access_token"]

        response = client.get(
            "/api/v2/auth/me", headers={"cookie": "yeti_session=" + token}
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["username"], "tomchop")

    def test_api_not_auth(self) -> None:
        response = client.get("/api/v2/auth/me")
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertEqual(data["detail"], "Could not validate credentials")

    def test_api_with_key(self) -> None:
        response = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": self.user1_apikey}
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["token_type"], "bearer")
        self.assertIn("access_token", data)

    def test_api_with_disabled_user(self) -> None:
        response = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": self.user2_apikey}
        )
        data = response.json()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            data["detail"], "User account disabled. Please contact your server admin."
        )

    def test_api_key_expiry(self) -> None:
        user = UserSensitive.find(username="tomchop")
        cases = {
            "expires-tomorrow": (datetime.timedelta(days=1), 200),
            "expired-yesterday": (datetime.timedelta(days=-1), 401),
        }
        for name, (expiration, expected) in cases.items():
            key = user.create_api_key(name, expiration_delta=expiration)
            with self.subTest(key=name):
                response = client.post(
                    "/api/v2/auth/api-token", headers={"x-yeti-apikey": key}
                )
                self.assertEqual(response.status_code, expected)

    def test_api_with_bad_key(self) -> None:
        response = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": "badkey"}
        )
        data = response.json()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(data["detail"], "Could not validate credentials")

    def test_api_key_used_directly_as_bearer(self) -> None:
        """A CLI-generated API key has no expiration. Used directly as a raw
        Bearer token (bypassing the /api-token exchange), it must not crash
        the server -- its JWT has no exp claim at all rather than a null
        one, so PyJWT's expiration check is skipped instead of erroring."""
        response = client.get(
            "/api/v2/auth/me",
            headers={"authorization": f"Bearer {self.user1_apikey}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["username"], "tomchop")

    def test_revoked_api_key_used_directly_as_bearer(self) -> None:
        user = UserSensitive.find(username="tomchop")
        disabled_key = user.create_api_key("disabled")
        deleted_key = user.create_api_key("deleted")
        user = UserSensitive.find(username="tomchop")
        user.api_keys["disabled"].enabled = False
        user.save()
        user.delete_api_key("deleted")

        for name, key in (("disabled", disabled_key), ("deleted", deleted_key)):
            with self.subTest(key=name):
                response = client.get(
                    "/api/v2/auth/me", headers={"authorization": f"Bearer {key}"}
                )
                self.assertEqual(response.status_code, 401)

    def test_api_key_bearer(self) -> None:
        response = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": self.user1_apikey}
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["token_type"], "bearer")
        self.assertIn("access_token", data)

        response = client.get(
            "/api/v2/auth/me",
            headers={"authorization": f"Bearer {data['access_token']}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["username"], "tomchop")

    def test_disabling_or_deleting_api_key_revokes_exchanged_session(self) -> None:
        user = UserSensitive.find(username="tomchop")
        key_disable = user.create_api_key("revoke-disable")
        key_delete = user.create_api_key("revoke-delete")

        sess_disable = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": key_disable}
        ).json()["access_token"]
        sess_delete = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": key_delete}
        ).json()["access_token"]

        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"authorization": f"Bearer {sess_disable}"}
            ).status_code,
            200,
        )

        user = UserSensitive.find(username="tomchop")
        user.api_keys["revoke-disable"].enabled = False
        user.save()
        user.delete_api_key("revoke-delete")

        for label, tok in (("disabled", sess_disable), ("deleted", sess_delete)):
            with self.subTest(case=label):
                self.assertEqual(
                    client.get(
                        "/api/v2/auth/me", headers={"authorization": f"Bearer {tok}"}
                    ).status_code,
                    401,
                )

    def test_recreating_deleted_api_key_name_does_not_revive_old_tokens(self) -> None:
        user = UserSensitive.find(username="tomchop")
        old_key = user.create_api_key("ci")
        old_session = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": old_key}
        ).json()["access_token"]

        user = UserSensitive.find(username="tomchop")
        user.delete_api_key("ci")
        new_key = user.create_api_key("ci")

        # Old raw key and old exchanged session stay invalid even after "ci" is recreated.
        self.assertEqual(
            client.post(
                "/api/v2/auth/api-token", headers={"x-yeti-apikey": old_key}
            ).status_code,
            401,
        )
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"authorization": f"Bearer {old_key}"}
            ).status_code,
            401,
        )
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"authorization": f"Bearer {old_session}"}
            ).status_code,
            401,
        )
        # New key works.
        self.assertEqual(
            client.post(
                "/api/v2/auth/api-token", headers={"x-yeti-apikey": new_key}
            ).status_code,
            200,
        )

    def test_expiring_api_key_jwt_carries_numeric_exp(self) -> None:
        import jwt as pyjwt

        user = UserSensitive.find(username="tomchop")
        expiring_key = user.create_api_key(
            "short-lived", expiration_delta=datetime.timedelta(hours=1)
        )
        non_expiring_key = user.create_api_key("permanent")

        exp_payload = pyjwt.decode(expiring_key, options={"verify_signature": False})
        perm_payload = pyjwt.decode(
            non_expiring_key, options={"verify_signature": False}
        )
        self.assertIsInstance(exp_payload.get("exp"), int)
        self.assertNotIn("exp", perm_payload)

        expired_key = user.create_api_key(
            "already-expired", expiration_delta=datetime.timedelta(seconds=-10)
        )
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"authorization": f"Bearer {expired_key}"}
            ).status_code,
            401,
        )

    def test_legacy_api_key_without_jti_works_until_rotated(self) -> None:
        from core.schemas.user import RegisteredApiKey, create_access_token

        user = UserSensitive.find(username="tomchop")
        legacy_record = RegisteredApiKey(
            name="legacy", sub=user.username, scopes=["all"], jti=None
        )
        user.api_keys["legacy"] = legacy_record
        user.save()
        legacy_token = create_access_token(
            {"name": "legacy", "sub": user.username, "scopes": ["all"]}
        )

        self.assertEqual(
            client.post(
                "/api/v2/auth/api-token", headers={"x-yeti-apikey": legacy_token}
            ).status_code,
            200,
        )
        # Rotating to a new key with a jti invalidates the legacy token.
        user = UserSensitive.find(username="tomchop")
        user.create_api_key("legacy")
        self.assertEqual(
            client.post(
                "/api/v2/auth/api-token", headers={"x-yeti-apikey": legacy_token}
            ).status_code,
            401,
        )

    def test_exchanged_api_session_cannot_renew_itself(self) -> None:
        """An exchanged /auth/api-token session carries token_use=session and
        must not be accepted back by /auth/api-token to extend its lifetime."""
        res = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": self.user1_apikey}
        )
        self.assertEqual(res.status_code, 200)
        session_token = res.json()["access_token"]

        renew = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": session_token}
        )
        self.assertEqual(renew.status_code, 401, renew.text)


ALLOWED_CLIENT_ID = "allowed-client.apps.googleusercontent.com"
EXCHANGE_PATH = "/api/v2/auth/google-access-token"

# The exchange route is only registered on deployments that configure it, so
# these tests serve the handler from an app of their own.
exchange_app = FastAPI()
exchange_app.add_api_route(EXCHANGE_PATH, auth.google_access_token, methods=["POST"])
exchange_client = TestClient(exchange_app)


def _tokeninfo_response(
    claims: dict[str, str] | None = None, status_code: int = 200
) -> httpx.Response:
    """Returns a fake response from Google's tokeninfo endpoint.

    Args:
        claims: Claims that replace or add to those of a valid token.
        status_code: HTTP status of the response.
    """
    body = {
        "azp": ALLOWED_CLIENT_ID,
        "aud": ALLOWED_CLIENT_ID,
        "email": "alice@example.com",
        "email_verified": "true",
        "scope": "email https://www.googleapis.com/auth/userinfo.email",
        "expires_in": "3599",
    }
    body.update(claims or {})
    return httpx.Response(
        status_code,
        json=body,
        request=httpx.Request("POST", auth.GOOGLE_TOKENINFO_URL),
    )


class GoogleAccessTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        UserSensitive(username="alice@example.com").save()
        UserSensitive(username="bob@example.com", enabled=False).save()

    @classmethod
    def tearDownClass(cls) -> None:
        database_arango.db.truncate()

    def setUp(self) -> None:
        client_ids_patcher = mock.patch.object(
            auth, "GOOGLE_ACCESS_TOKEN_CLIENT_IDS", frozenset({ALLOWED_CLIENT_ID})
        )
        client_ids_patcher.start()
        self.addCleanup(client_ids_patcher.stop)
        tokeninfo_patcher = mock.patch.object(
            httpx.AsyncClient,
            "post",
            new_callable=mock.AsyncMock,
            return_value=_tokeninfo_response(),
        )
        self.mock_post = tokeninfo_patcher.start()
        self.addCleanup(tokeninfo_patcher.stop)

    def _exchange(self) -> httpx.Response:
        return exchange_client.post(EXCHANGE_PATH, json={"access_token": "fake-token"})

    def test_exchange(self) -> None:
        response = self._exchange()
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["token_type"], "bearer")

        response = client.get(
            "/api/v2/auth/me",
            headers={"authorization": f"Bearer {data['access_token']}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["username"], "alice@example.com")

    def test_exchanged_google_session_cannot_manage_keys_or_passwords(self) -> None:
        """Tokens minted via /google-access-token carry token_use=session and
        must be refused on key/password management routes."""
        token = self._exchange().json()["access_token"]
        alice = UserSensitive.find(username="alice@example.com")
        assert alice is not None
        headers = {"authorization": f"Bearer {token}"}

        self.assertEqual(
            client.post(
                "/api/v2/users/new-api-key",
                json={"user_id": alice.id, "name": "permanent"},
                headers=headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/v2/users/reset-password",
                json={"user_id": alice.id, "new_password": "pw"},
                headers=headers,
            ).status_code,
            403,
        )

    def test_token_sent_in_form_body(self) -> None:
        self._exchange()
        self.mock_post.assert_awaited_once_with(
            auth.GOOGLE_TOKENINFO_URL, data={"access_token": "fake-token"}
        )

    def test_tokeninfo_client_settings(self) -> None:
        with mock.patch.object(
            httpx, "AsyncClient", wraps=httpx.AsyncClient
        ) as mock_client_class:
            self._exchange()
        mock_client_class.assert_called_once_with(
            timeout=auth.GOOGLE_TOKENINFO_TIMEOUT_SECONDS,
            verify=auth.GOOGLE_TOKENINFO_SSL_CONTEXT,
        )

    @unittest.skipIf(
        auth.AUTH_MODULE == "oidc" and auth.GOOGLE_ACCESS_TOKEN_CLIENT_IDS,
        "The test configuration enables the exchange endpoint.",
    )
    def test_not_registered_without_configuration(self) -> None:
        response = client.post(EXCHANGE_PATH, json={"access_token": "fake-token"})
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(EXCHANGE_PATH, webapp.app.openapi()["paths"])
        self.mock_post.assert_not_called()

    def test_rejected_claims(self) -> None:
        # Maps each case to the reason that the rejection log line must give.
        cases = {
            "client not allowed": (
                {"azp": "other-client.apps.googleusercontent.com"},
                "is not allowed",
            ),
            "no client": ({"azp": ""}, "is not allowed"),
            "non-identity scope": (
                {"scope": "email https://www.googleapis.com/auth/cloud-platform"},
                "are not identity scopes",
            ),
            "no scope": ({"scope": ""}, "are not identity scopes"),
            "email not verified": (
                {"email_verified": "false"},
                "missing or not verified",
            ),
            "no email": ({"email": ""}, "missing or not verified"),
        }
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, sys.maxsize)
        for name, (claims, reason) in cases.items():
            with self.subTest(name):
                self.mock_post.return_value = _tokeninfo_response(claims)
                with self.assertLogs(auth.logger, logging.INFO) as logs:
                    response = self._exchange()
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json()["detail"], "Invalid token provided")
                output = "\n".join(logs.output)
                self.assertIn("Rejected access token", output)
                self.assertIn(reason, output)
                self.assertNotIn("fake-token", output)

    def test_token_rejected_by_google(self) -> None:
        self.mock_post.return_value = _tokeninfo_response(status_code=400)
        response = self._exchange()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["detail"], "Invalid token provided")

    def test_google_error(self) -> None:
        self.mock_post.return_value = _tokeninfo_response(status_code=503)
        response = self._exchange()
        self.assertEqual(response.status_code, 503)

    def test_google_invalid_response(self) -> None:
        responses = {
            "not JSON": httpx.Response(200, content=b"<html></html>"),
            "not an object": httpx.Response(200, json=["alice@example.com"]),
        }
        for name, tokeninfo_response in responses.items():
            with self.subTest(name):
                self.mock_post.return_value = tokeninfo_response
                response = self._exchange()
                self.assertEqual(response.status_code, 503)

    def test_google_unreachable(self) -> None:
        errors = {
            "connection error": httpx.ConnectError("unreachable"),
            "timeout": httpx.ReadTimeout("timed out"),
        }
        for name, error in errors.items():
            with self.subTest(name):
                self.mock_post.side_effect = error
                response = self._exchange()
                self.assertEqual(response.status_code, 503)

    def test_unknown_user(self) -> None:
        self.mock_post.return_value = _tokeninfo_response(
            {"email": "carol@example.com"}
        )
        response = self._exchange()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json()["detail"], "Invalid user. Please contact your server admin."
        )

    def test_disabled_user(self) -> None:
        self.mock_post.return_value = _tokeninfo_response({"email": "bob@example.com"})
        response = self._exchange()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json()["detail"],
            "User account disabled. Please contact your server admin.",
        )


oidc_app = FastAPI()
oidc_app.add_api_route("/oidc-callback", auth.oidc_callback)
oidc_app.add_api_route("/oidc-callback-token", auth.oidc_api_callback, methods=["POST"])
oidc_app.add_api_route("/oidc-login", auth.login_info)
oidc_client = TestClient(oidc_app, follow_redirects=False)
OIDC_CLIENT_ID = "yeti.apps.googleusercontent.com"


class OIDCRedirectURITest(unittest.TestCase):
    """The callback URL handed to the identity provider is built on webroot."""

    def redirect_uri(self, webroot: str) -> str:
        oauth = mock.Mock()
        oauth.oidc.authorize_redirect = mock.AsyncMock(
            return_value=RedirectResponse("https://idp.example.com/authorize")
        )
        with (
            mock.patch.object(auth, "YETI_WEBROOT", webroot),
            mock.patch.object(auth, "get_oauth_client", return_value=oauth),
        ):
            response = oidc_client.get("/oidc-login")
        self.assertEqual(response.status_code, 307)
        _, redirect_uri = oauth.oidc.authorize_redirect.await_args.args
        return str(redirect_uri)

    def test_webroot_with_or_without_trailing_slash(self) -> None:
        for webroot in ("https://yeti.example.com", "https://yeti.example.com/"):
            with self.subTest(webroot=webroot):
                self.assertEqual(
                    self.redirect_uri(webroot),
                    "https://yeti.example.com/oidc-callback",
                )

    @unittest.skipIf(
        auth.AUTH_MODULE == "oidc", "The test configuration uses OIDC authentication."
    )
    def test_not_registered_without_oidc(self) -> None:
        response = client.get("/api/v2/auth/oidc-login")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("/api/v2/auth/oidc-login", webapp.app.openapi()["paths"])


class OIDCLoginTest(unittest.TestCase):
    """Logins through an identity provider need a verified email address."""

    @classmethod
    def setUpClass(cls) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        UserSensitive(username="alice@example.com").save()

    @classmethod
    def tearDownClass(cls) -> None:
        database_arango.db.truncate()

    def browser_login(self, claims: dict) -> httpx.Response:
        oauth = mock.Mock()
        oauth.oidc.authorize_access_token = mock.AsyncMock(
            return_value={"userinfo": claims}
        )
        with mock.patch.object(auth, "get_oauth_client", return_value=oauth):
            return oidc_client.get("/oidc-callback")

    def token_login(self, claims: dict) -> httpx.Response:
        idinfo = {"aud": OIDC_CLIENT_ID, **claims}
        with (
            mock.patch.dict("os.environ", {"YETI_AUTH_OIDC_CLIENT_ID": OIDC_CLIENT_ID}),
            mock.patch.object(
                auth.google_oauth_id_token,
                "verify_oauth2_token",
                return_value=idinfo,
            ),
        ):
            return oidc_client.post("/oidc-callback-token", json={"id_token": "x"})

    def test_verified_or_unstated_email(self) -> None:
        for name, claims in (
            ("verified", {"email": "alice@example.com", "email_verified": True}),
            ("not stated", {"email": "alice@example.com"}),
        ):
            with self.subTest(claims=name):
                response = self.browser_login(claims)
                self.assertEqual(response.status_code, 307)
                self.assertIn("yeti_session", response.headers["set-cookie"])

                response = self.token_login(claims)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["token_type"], "bearer")

    def test_new_user_joins_default_groups(self) -> None:
        """A user created by a first login gets the default group that the API
        and the CLI give new users. Without it, once an admin enables them
        under RBAC, they have no ACL path to anything."""
        response = self.browser_login({"email": "carol@example.com"})
        self.assertEqual(response.status_code, 401)

        user = UserSensitive.find(username="carol@example.com")
        self.assertFalse(user.enabled)
        all_users = rbac.Group.find(name="All users")
        self.assertIsNotNone(all_users, "the All users group should have been created")
        self.assertTrue(
            user.has_permissions(all_users.extended_id, roles.Permission.READ)
        )
        # READER, not OWNER: a plain user does not get to delete the group.
        self.assertFalse(
            user.has_permissions(all_users.extended_id, roles.Permission.DELETE)
        )

    def test_unverified_email(self) -> None:
        claims = {"email": "alice@example.com", "email_verified": False}
        for login in (self.browser_login, self.token_login):
            with self.subTest(login=login.__name__):
                response = login(claims)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("set-cookie", response.headers)
                self.assertIn(
                    "reports that your email address (alice@example.com) is not verified",
                    response.json()["detail"],
                )

    def test_disabled_user_gets_no_session(self) -> None:
        """A first login creates a disabled user. Until an admin enables it,
        every later login is refused as well, with no session cookie."""
        for attempt in ("first", "second"):
            with self.subTest(login=attempt):
                response = self.browser_login({"email": "bob@example.com"})
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("set-cookie", response.headers)
                self.assertEqual(
                    response.json()["detail"],
                    "User account disabled. Please contact your server admin.",
                )
        self.assertFalse(UserSensitive.find(username="bob@example.com").enabled)

    def test_unverified_email_creates_no_user(self) -> None:
        self.browser_login({"email": "mallory@example.com", "email_verified": False})
        self.assertIsNone(UserSensitive.find(username="mallory@example.com"))

    def test_no_email(self) -> None:
        """A login without an email address can't be matched to a user. It is
        refused with an explanation, not answered with a server error."""
        for name, claims in (("not sent", {}), ("empty", {"email": ""})):
            for login in (self.browser_login, self.token_login):
                with self.subTest(email=name, login=login.__name__):
                    response = login(claims)
                    self.assertEqual(response.status_code, 401)
                    self.assertNotIn("set-cookie", response.headers)
                    self.assertIn(
                        "did not report an email address", response.json()["detail"]
                    )
        self.assertIsNone(UserSensitive.find(username=""))

    def test_whitespace_padded_and_blank_email(self) -> None:
        """A whitespace-padded email resolves to the existing user without
        overwriting them; an all-whitespace email is refused."""
        admin = UserSensitive(
            username="padded-admin@example.com", admin=True, enabled=True
        ).save()
        response = self.browser_login({"email": " padded-admin@example.com "})
        self.assertEqual(response.status_code, 307)
        refreshed = UserSensitive.get(admin.id)
        self.assertTrue(refreshed.enabled)
        self.assertTrue(refreshed.admin)

        for login in (self.browser_login, self.token_login):
            with self.subTest(login=login.__name__):
                response = login({"email": "   "})
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("set-cookie", response.headers)
        self.assertIsNone(UserSensitive.find(username=""))

    def test_invalid_id_token(self) -> None:
        """An ID token that fails validation, such as one from another issuer,
        is refused. The reason goes to the log, not to the browser."""
        oauth = mock.Mock()
        oauth.oidc.authorize_access_token = mock.AsyncMock(
            side_effect=InvalidClaimError("iss")
        )
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, sys.maxsize)
        with (
            mock.patch.object(auth, "get_oauth_client", return_value=oauth),
            self.assertLogs(auth.logger, logging.WARNING) as logs,
        ):
            response = oidc_client.get("/oidc-callback")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("set-cookie", response.headers)
        self.assertEqual(
            response.json()["detail"],
            "The identity provider's response could not be validated. "
            "Please contact your server admin.",
        )
        self.assertIn("Invalid claim: 'iss'", "\n".join(logs.output))

    def test_oidc_token_exchange_cannot_manage_keys_or_accounts(self) -> None:
        """Sessions minted via /oidc-callback-token carry token_use=session and
        must be refused on key/password/account management routes."""
        admin = UserSensitive(
            username="oidc-admin@example.com", admin=True, enabled=True
        ).save()
        res = self.token_login(
            {"email": "oidc-admin@example.com", "email_verified": True}
        )
        self.assertEqual(res.status_code, 200, res.text)
        token = res.json()["access_token"]
        headers = {"authorization": f"Bearer {token}"}

        # Still accepted for normal API routes.
        self.assertEqual(
            client.get("/api/v2/auth/me", headers=headers).status_code, 200
        )
        # Refused for key, password, and account management.
        self.assertEqual(
            client.post(
                "/api/v2/users/new-api-key",
                json={"user_id": admin.id, "name": "minted"},
                headers=headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/v2/users/",
                json={"username": "backdoor", "password": "pw", "admin": True},
                headers=headers,
            ).status_code,
            403,
        )

    def test_oidc_browser_session_bound_to_user_id(self) -> None:
        """An OIDC browser cookie must stop working if the user is deleted and
        recreated under the same email address."""
        old_user = UserSensitive(
            username="reused@example.com", admin=False, enabled=True
        ).save()
        res = self.browser_login(
            {"email": "reused@example.com", "email_verified": True}
        )
        self.assertEqual(res.status_code, 307)
        cookie_val = res.cookies.get("yeti_session")
        assert cookie_val is not None
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"cookie": f"yeti_session={cookie_val}"}
            ).status_code,
            200,
        )

        old_user.delete()
        UserSensitive(username="reused@example.com", admin=True, enabled=True).save()
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"cookie": f"yeti_session={cookie_val}"}
            ).status_code,
            401,
        )
