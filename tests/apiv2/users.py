import logging
import sys
import unittest

from fastapi.testclient import TestClient

from core import database_arango
from core.schemas import entity, rbac, roles
from core.schemas.user import UserSensitive, create_access_token
from core.web import webapp

client = TestClient(webapp.app)


class userTest(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(sys.maxsize)
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

        self.admin = UserSensitive(username="admin", admin=True).save()
        self.user = UserSensitive(username="tomchop", admin=False).save()
        self.admin_token = create_access_token(
            {"sub": self.admin.username, "uid": self.admin.id, "enabled": True}
        )
        self.user_token = create_access_token(
            {"sub": self.user.username, "uid": self.user.id, "enabled": True}
        )

        self.group1 = rbac.Group(name="testGroup").save()

        self.user.link_to_acl(self.group1, roles.Role.OWNER)

    def test_get_user_details(self):
        response = client.get(
            f"/api/v2/users/{self.user.id}",
            headers={"Authorization": f"Bearer {self.user_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(data)
        self.assertEqual(data["user"]["username"], "tomchop")
        self.assertEqual(data["groups"][0]["name"], "testGroup")
        self.assertIn("tomchop", data["groups"][0]["acls"], "testGroup")
        self.assertEqual(data["groups"][0]["acls"]["tomchop"]["role"], 7)

    def test_search_users(self):
        response = client.post(
            "/api/v2/users/search",
            json={"username": "tomch"},
            headers={"Authorization": f"Bearer {self.user_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(data)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["users"][0]["username"], "tomchop")

    def test_search_empty_username(self):
        response = client.post(
            "/api/v2/users/search",
            json={"username": ""},
            headers={"Authorization": f"Bearer {self.user_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(data)
        self.assertEqual(data["total"], 2)

    def test_toggle_user_admin(self):
        response = client.post(
            "/api/v2/users/toggle",
            json={"user_id": self.user.id, "field": "enabled"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["username"], "tomchop")
        self.assertEqual(data["enabled"], False)
        self.assertEqual(data["admin"], False)

        response = client.post(
            "/api/v2/users/toggle",
            json={"user_id": self.user.id, "field": "admin"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        data = response.json()

        self.assertEqual(data["enabled"], False)
        self.assertEqual(data["admin"], True)

    def test_toggle_user_unprivileged(self):
        response = client.post(
            "/api/v2/users/toggle",
            json={"user_id": self.admin.id, "field": "enabled"},
            headers={"Authorization": f"Bearer {self.user_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 403, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["detail"], "user tomchop is not an admin")

    def test_toggle_user_self(self):
        response = client.post(
            "/api/v2/users/toggle",
            json={"user_id": self.admin.id, "field": "enabled"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 400, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["detail"], "cannot toggle own user (admin)")

    def test_new_api_key(self):
        response = client.post(
            "/api/v2/users/new-api-key",
            json={"user_id": self.user.id, "name": "my API key"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["name"], "my API key")
        self.assertTrue(len(data["token"]) > 32)

    def test_toggle_api_key(self):
        response = client.post(
            "/api/v2/users/new-api-key",
            json={"user_id": self.user.id, "name": "my API key"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["name"], "my API key")
        self.assertTrue(len(data["token"]) > 32)

        response = client.post(
            "/api/v2/users/toggle-api-key",
            json={"user_id": self.user.id, "name": "my API key"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["enabled"], False)

        response = client.get(
            f"/api/v2/users/{self.user.id}",
            headers={"Authorization": f"Bearer {self.user_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["user"]["api_keys"]["my API key"]["enabled"], False, data)

    def test_delete_api_key(self):
        response = client.post(
            "/api/v2/users/new-api-key",
            json={"user_id": self.user.id, "name": "my API key"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["name"], "my API key")
        self.assertTrue(len(data["token"]) > 32)

        response = client.post(
            "/api/v2/users/delete-api-key",
            json={"user_id": self.user.id, "name": "my API key"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertNotIn("my API key", data["api_keys"])

    def test_reset_own_password(self):
        response = client.post(
            "/api/v2/users/reset-password",
            json={"user_id": self.user.id, "new_password": "newpassword"},
            headers={"Authorization": f"Bearer {self.user_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["username"], "tomchop")
        self.assertTrue(UserSensitive.get(self.user.id).verify_password("newpassword"))

    def test_reset_password_unprivileged(self):
        response = client.post(
            "/api/v2/users/reset-password",
            json={"user_id": self.admin.id, "new_password": "newpassword"},
            headers={"Authorization": f"Bearer {self.user_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 401, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["detail"], "cannot reset password for other users")

    def test_rest_password_admin(self):
        response = client.post(
            "/api/v2/users/reset-password",
            json={"user_id": self.user.id, "new_password": "newpassword"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["username"], "tomchop")
        self.assertTrue(UserSensitive.get(self.user.id).verify_password("newpassword"))

    def test_delete_user(self):
        user_in_db = UserSensitive.get(self.user.id)
        assert user_in_db is not None
        self.assertEqual(user_in_db.username, "tomchop")

        response = client.delete(
            f"/api/v2/users/{self.user.id}",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        response.json()
        self.assertEqual(response.status_code, 200)

        user_in_db = UserSensitive.get(self.user.id)
        self.assertIsNone(user_in_db)

    def test_delete_user_unprivileged(self):
        response = client.delete(
            f"/api/v2/users/{self.admin.id}",
            headers={"Authorization": f"Bearer {self.user_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 403, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["detail"], "user tomchop is not an admin")

    def test_create_user(self):
        rbac.Group(name="All users").save()
        rbac.Group(name="Admins").save()

        response = client.post(
            "/api/v2/users/",
            json={"username": "newuser", "password": "password", "admin": True},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(data)
        self.assertEqual(data["username"], "newuser")
        self.assertEqual(data["admin"], True)

        user = UserSensitive.get(data["id"])
        self.assertIsNotNone(user)
        self.assertEqual(user.username, "newuser")

    def test_patch_user(self):
        response = client.patch(
            "/api/v2/users/role",
            json={"user_id": self.user.id, "role": roles.Role.OWNER},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        data = response.json()
        self.assertEqual(response.status_code, 200, data)
        self.assertIsNotNone(data)
        self.assertEqual(data["global_role"], roles.Role.OWNER)

        user = UserSensitive.get(self.user.id)
        self.assertIsNotNone(user)
        self.assertEqual(user.global_role, roles.Role.OWNER)

    def test_patch_user_role_every_valid_value(self):
        """Every value Role actually declares (0, 1, 3, 7) must be settable."""
        for role in roles.Role:
            with self.subTest(role=role):
                response = client.patch(
                    "/api/v2/users/role",
                    json={"user_id": self.user.id, "role": role},
                    headers={"Authorization": f"Bearer {self.admin_token}"},
                )
                data = response.json()
                self.assertEqual(response.status_code, 200, data)
                self.assertEqual(data["global_role"], role)

                user = UserSensitive.get(self.user.id)
                self.assertEqual(user.global_role, role)

    def test_patch_user_role_rejects_non_composite_values(self):
        """Values Permission accepts but Role doesn't (2, 4, 5, 6) -- and
        values outside Permission's range entirely (8, -1) -- must be
        rejected with a clean 422, not silently accepted.
        """
        for invalid_role in (2, 4, 5, 6, 8, -1):
            with self.subTest(invalid_role=invalid_role):
                response = client.patch(
                    "/api/v2/users/role",
                    json={"user_id": self.user.id, "role": invalid_role},
                    headers={"Authorization": f"Bearer {self.admin_token}"},
                )
                self.assertEqual(response.status_code, 422, response.json())

                # Rejected requests must not have side effects.
                user = UserSensitive.get(self.user.id)
                self.assertNotEqual(user.global_role, invalid_role)

    def test_toggle_admin_aligns_default_groups(self):
        """Demoting an admin removes them from Admins and lowers All users to
        READER; promoting restores OWNER on both; toggling enabled leaves
        groups unchanged."""
        rbac.RBAC_ENABLED = True
        database_arango.RBAC_ENABLED = True
        self.addCleanup(setattr, rbac, "RBAC_ENABLED", False)
        self.addCleanup(setattr, database_arango, "RBAC_ENABLED", False)

        res = client.post(
            "/api/v2/users/",
            json={"username": "former", "password": "password", "admin": True},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        former_id = res.json()["id"]
        former = UserSensitive.get(former_id)
        former_token = client.post(
            "/api/v2/auth/api-token",
            headers={"x-yeti-apikey": former.create_api_key("default")},
        ).json()["access_token"]

        admins_group = rbac.Group.find(name="Admins")
        all_users_group = rbac.Group.find(name="All users")
        restricted = entity.Investigation(name="admins-only").save()
        admins_group.link_to_acl(restricted, roles.Role.OWNER)

        # Toggling enabled must leave admin group links intact.
        self.assertEqual(
            client.post(
                "/api/v2/users/toggle",
                json={"user_id": former_id, "field": "enabled"},
                headers={"Authorization": f"Bearer {self.admin_token}"},
            ).status_code,
            200,
        )
        self.assertTrue(
            former.has_permissions(admins_group.extended_id, roles.Role.OWNER)
        )
        # Re-enable before demoting.
        client.post(
            "/api/v2/users/toggle",
            json={"user_id": former_id, "field": "enabled"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

        # Demote from admin.
        res = client.post(
            "/api/v2/users/toggle",
            json={"user_id": former_id, "field": "admin"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertFalse(res.json()["admin"])
        self.assertFalse(
            former.has_permissions(admins_group.extended_id, roles.Permission.READ)
        )
        self.assertTrue(
            former.has_permissions(all_users_group.extended_id, roles.Permission.READ)
        )
        self.assertFalse(
            former.has_permissions(all_users_group.extended_id, roles.Permission.DELETE)
        )

        former_h = {"Authorization": f"Bearer {former_token}"}
        self.assertEqual(
            client.get(
                f"/api/v2/entities/{restricted.id}", headers=former_h
            ).status_code,
            403,
        )
        self.assertEqual(
            client.delete(
                f"/api/v2/groups/{all_users_group.id}", headers=former_h
            ).status_code,
            403,
        )

        # Re-promote to admin restores OWNER on both default groups.
        res = client.post(
            "/api/v2/users/toggle",
            json={"user_id": former_id, "field": "admin"},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertTrue(res.json()["admin"])
        self.assertTrue(
            former.has_permissions(admins_group.extended_id, roles.Role.OWNER)
        )
        self.assertTrue(
            former.has_permissions(all_users_group.extended_id, roles.Role.OWNER)
        )

    def test_api_key_cannot_manage_keys_or_passwords(self):
        """Neither a raw API key nor an exchanged /auth/api-token session may
        mint/toggle/delete API keys or reset passwords."""
        raw_key = self.user.create_api_key("integration")
        exchanged = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": raw_key}
        ).json()["access_token"]

        endpoints = [
            (
                "/api/v2/users/new-api-key",
                {"user_id": self.user.id, "name": "minted"},
            ),
            (
                "/api/v2/users/toggle-api-key",
                {"user_id": self.user.id, "name": "integration"},
            ),
            (
                "/api/v2/users/delete-api-key",
                {"user_id": self.user.id, "name": "integration"},
            ),
            (
                "/api/v2/users/reset-password",
                {"user_id": self.user.id, "new_password": "newpassword"},
            ),
        ]
        for label, token in (("raw", raw_key), ("exchanged", exchanged)):
            headers = {"Authorization": f"Bearer {token}"}
            for path, payload in endpoints:
                with self.subTest(token_kind=label, path=path):
                    res = client.post(path, json=payload, headers=headers)
                    self.assertEqual(res.status_code, 403, res.text)

    def test_admin_api_key_cannot_manage_accounts(self):
        """Neither a raw admin API key nor an exchanged /auth/api-token session
        may create, toggle, change role of, or delete accounts."""
        raw_key = self.admin.create_api_key("admin-ci")
        exchanged = client.post(
            "/api/v2/auth/api-token", headers={"x-yeti-apikey": raw_key}
        ).json()["access_token"]

        for label, token in (("raw", raw_key), ("exchanged", exchanged)):
            headers = {"Authorization": f"Bearer {token}"}
            with self.subTest(token_kind=label, route="create"):
                res = client.post(
                    "/api/v2/users/",
                    json={"username": "backdoor", "password": "pw", "admin": True},
                    headers=headers,
                )
                self.assertEqual(res.status_code, 403, res.text)
            with self.subTest(token_kind=label, route="toggle"):
                res = client.post(
                    "/api/v2/users/toggle",
                    json={"user_id": self.user.id, "field": "admin"},
                    headers=headers,
                )
                self.assertEqual(res.status_code, 403, res.text)
            with self.subTest(token_kind=label, route="role"):
                res = client.patch(
                    "/api/v2/users/role",
                    json={"user_id": self.user.id, "role": roles.Role.OWNER},
                    headers=headers,
                )
                self.assertEqual(res.status_code, 403, res.text)
            with self.subTest(token_kind=label, route="delete"):
                res = client.delete(
                    f"/api/v2/users/{self.user.id}",
                    headers=headers,
                )
                self.assertEqual(res.status_code, 403, res.text)

        self.assertIsNone(UserSensitive.find(username="backdoor"))
        refreshed = UserSensitive.get(self.user.id)
        assert refreshed is not None
        self.assertFalse(refreshed.admin)

    def test_create_user_existing_username_returns_409(self):
        """Creating a user whose username already exists must return 409 without
        overwriting password, enabled flag, or role."""
        existing = UserSensitive(
            username="disabled", enabled=False, global_role=roles.Role.OWNER
        )
        existing.set_password("old")
        existing = existing.save()

        response = client.post(
            "/api/v2/users/",
            json={"username": "disabled", "password": "new", "admin": True},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()["detail"], "User disabled already exists")

        user = UserSensitive.find(username="disabled")
        assert user is not None
        self.assertEqual(user.id, existing.id)
        self.assertFalse(user.enabled)
        self.assertFalse(user.admin)
        self.assertEqual(user.global_role, roles.Role.OWNER)
        self.assertTrue(user.verify_password("old"))

    def test_recreating_deleted_username_does_not_inherit_sessions_or_exports(self):
        """Deleting a user invalidates its interactive sessions (via uid binding)
        and removes its owned ExportTasks, even if the username is recreated."""
        from core.schemas.task import ExportTask
        from core.schemas.template import Template

        Template(name="t", template="{{ data }}").save()
        export = ExportTask(
            name="tomchop-export", template_name="t", owner=self.user.username
        ).save()
        other_export = ExportTask(
            name="admin-export", template_name="t", owner=self.admin.username
        ).save()

        # Verify old interactive session works before deletion.
        old_headers = {"Authorization": f"Bearer {self.user_token}"}
        self.assertEqual(
            client.get("/api/v2/auth/me", headers=old_headers).status_code, 200
        )

        # Delete user via API.
        res = client.delete(
            f"/api/v2/users/{self.user.id}",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertIsNone(ExportTask.get(export.id))
        self.assertIsNotNone(ExportTask.get(other_export.id))

        # Recreate the same username (even as an admin).
        res = client.post(
            "/api/v2/users/",
            json={"username": "tomchop", "password": "newpw", "admin": True},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        new_id = res.json()["id"]
        self.assertNotEqual(new_id, self.user.id)

        # Old session token (old uid) and uid-less legacy token must both be refused.
        self.assertEqual(
            client.get("/api/v2/auth/me", headers=old_headers).status_code, 401
        )
        uidless_token = create_access_token({"sub": "tomchop", "enabled": True})
        self.assertEqual(
            client.get(
                "/api/v2/auth/me",
                headers={"Authorization": f"Bearer {uidless_token}"},
            ).status_code,
            401,
        )

    def test_concurrent_reset_password_does_not_revert_admin_changes(self):
        """A password reset whose hash finishes after an admin disables, demotes,
        lowers role, or revokes/deletes an API key must not overwrite those fields."""
        from unittest import mock

        target = UserSensitive(
            username="victim", admin=True, enabled=True, global_role=roles.Role.OWNER
        )
        target.set_password("initial")
        target = target.save()
        key_keep = target.create_api_key("keep-disabled")
        target.create_api_key("to-delete")

        target_token = create_access_token(
            {"sub": target.username, "uid": target.id, "enabled": True}
        )

        # Deterministically interleave admin mutations while bcrypt is running
        # inside reset-password's update_password().
        orig_set_password = UserSensitive.set_password
        interleaved = {"done": False}

        def slow_set_password(self_user, plain_password: str) -> None:
            orig_set_password(self_user, plain_password)
            if not interleaved["done"]:
                interleaved["done"] = True
                admin_h = {"Authorization": f"Bearer {self.admin_token}"}
                self.assertEqual(
                    client.post(
                        "/api/v2/users/toggle",
                        json={"user_id": target.id, "field": "enabled"},
                        headers=admin_h,
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v2/users/toggle",
                        json={"user_id": target.id, "field": "admin"},
                        headers=admin_h,
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.patch(
                        "/api/v2/users/role",
                        json={"user_id": target.id, "role": roles.Role.READER},
                        headers=admin_h,
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v2/users/toggle-api-key",
                        json={"user_id": target.id, "name": "keep-disabled"},
                        headers=admin_h,
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v2/users/delete-api-key",
                        json={"user_id": target.id, "name": "to-delete"},
                        headers=admin_h,
                    ).status_code,
                    200,
                )

        with mock.patch.object(UserSensitive, "set_password", slow_set_password):
            res = client.post(
                "/api/v2/users/reset-password",
                json={"user_id": target.id, "new_password": "updated"},
                headers={"Authorization": f"Bearer {target_token}"},
            )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertTrue(interleaved["done"])

        final = UserSensitive.get(target.id)
        assert final is not None
        self.assertTrue(final.verify_password("updated"))
        self.assertFalse(final.enabled)
        self.assertFalse(final.admin)
        self.assertEqual(final.global_role, roles.Role.READER)
        assert final.api_keys is not None
        self.assertIn("keep-disabled", final.api_keys)
        self.assertFalse(final.api_keys["keep-disabled"].enabled)
        self.assertNotIn("to-delete", final.api_keys)
        self.assertEqual(
            client.get(
                "/api/v2/auth/me", headers={"Authorization": f"Bearer {key_keep}"}
            ).status_code,
            401,
        )
