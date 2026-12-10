import os
import tempfile
import unittest
from unittest import mock

import redis
from kombu import Connection

from core.config import config as config_module
from core.config.config import Config

REDIS_ENV_KEYS = (
    "YETI_REDIS_HOST",
    "YETI_REDIS_PORT",
    "YETI_REDIS_USERNAME",
    "YETI_REDIS_PASSWORD",
    "YETI_REDIS_DATABASE",
)


def _clean_redis_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in REDIS_ENV_KEYS}


class RedisUrlConfigTest(unittest.TestCase):
    def _make_config(self, conf_text: str = "") -> Config:
        with tempfile.TemporaryDirectory() as tmpdir:
            if conf_text:
                with open(
                    os.path.join(tmpdir, "yeti.conf"), "w", encoding="utf-8"
                ) as fh:
                    fh.write(conf_text)
            with mock.patch.object(config_module, "YETI_ROOT", tmpdir):
                return Config()

    def test_defaults_without_credentials(self) -> None:
        cfg = self._make_config()
        with mock.patch.dict(os.environ, _clean_redis_env(), clear=True):
            self.assertEqual(cfg.redis_url(), "redis://redis/")

    def test_host_port_database_from_env(self) -> None:
        cfg = self._make_config()
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "cache.internal",
            "YETI_REDIS_PORT": "6380",
            "YETI_REDIS_DATABASE": "0",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            url = cfg.redis_url()
        self.assertEqual(url, "redis://cache.internal:6380/0")

    def test_password_only_with_special_chars(self) -> None:
        cfg = self._make_config()
        secret = "p@ss:w/rd#1%2?3"
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "redis",
            "YETI_REDIS_PORT": "6379",
            "YETI_REDIS_DATABASE": "0",
            "YETI_REDIS_PASSWORD": secret,
        }
        with mock.patch.dict(os.environ, env, clear=True):
            url = cfg.redis_url()
        self.assertEqual(url, "redis://:p%40ss%3Aw%2Frd%231%252%3F3@redis:6379/0")

        redis_kwargs = redis.from_url(url).connection_pool.connection_kwargs
        self.assertIsNone(redis_kwargs.get("username"))
        self.assertEqual(redis_kwargs.get("password"), secret)
        self.assertEqual(redis_kwargs.get("host"), "redis")
        self.assertEqual(redis_kwargs.get("port"), 6379)
        self.assertEqual(redis_kwargs.get("db"), 0)

        kombu_conn = Connection(url)
        self.assertIsNone(kombu_conn.userid)
        self.assertEqual(kombu_conn.password, secret)
        self.assertEqual(kombu_conn.hostname, "redis")
        self.assertEqual(kombu_conn.port, 6379)
        self.assertEqual(kombu_conn.virtual_host, "0")

    def test_username_and_password_with_special_chars(self) -> None:
        cfg = self._make_config()
        username = "yeti:user@prod"
        secret = "s/e#c%r@et"
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "redis",
            "YETI_REDIS_PORT": "6379",
            "YETI_REDIS_DATABASE": "2",
            "YETI_REDIS_USERNAME": username,
            "YETI_REDIS_PASSWORD": secret,
        }
        with mock.patch.dict(os.environ, env, clear=True):
            url = cfg.redis_url()
        self.assertEqual(
            url, "redis://yeti%3Auser%40prod:s%2Fe%23c%25r%40et@redis:6379/2"
        )

        redis_kwargs = redis.from_url(url).connection_pool.connection_kwargs
        self.assertEqual(redis_kwargs.get("username"), username)
        self.assertEqual(redis_kwargs.get("password"), secret)
        self.assertEqual(redis_kwargs.get("db"), 2)

        kombu_conn = Connection(url)
        self.assertEqual(kombu_conn.userid, username)
        self.assertEqual(kombu_conn.password, secret)
        self.assertEqual(kombu_conn.virtual_host, "2")

    def test_username_only(self) -> None:
        cfg = self._make_config()
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "redis",
            "YETI_REDIS_PORT": "6379",
            "YETI_REDIS_USERNAME": "alice",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            url = cfg.redis_url()
        self.assertEqual(url, "redis://alice@redis:6379/")

        redis_kwargs = redis.from_url(url).connection_pool.connection_kwargs
        self.assertEqual(redis_kwargs.get("username"), "alice")
        self.assertIsNone(redis_kwargs.get("password"))

        kombu_conn = Connection(url)
        self.assertEqual(kombu_conn.userid, "alice")
        self.assertIsNone(kombu_conn.password)

    def test_empty_credentials_omitted(self) -> None:
        cfg = self._make_config()
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "redis",
            "YETI_REDIS_USERNAME": "",
            "YETI_REDIS_PASSWORD": "",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(cfg.redis_url(), "redis://redis/")

    def test_numeric_and_boolean_passwords_preserved_verbatim(self) -> None:
        for raw_password in ("001234", "0", "false", "true", "yes", "on", "off"):
            cfg = self._make_config(
                f"[redis]\nhost = redis\npassword = {raw_password}\n"
            )
            with mock.patch.dict(os.environ, _clean_redis_env(), clear=True):
                self.assertEqual(cfg.redis_url(), f"redis://:{raw_password}@redis/")

            env = _clean_redis_env() | {
                "YETI_REDIS_HOST": "redis",
                "YETI_REDIS_PASSWORD": raw_password,
            }
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(cfg.redis_url(), f"redis://:{raw_password}@redis/")

        # Non-raw Config.get() keeps its existing int/bool coercion behavior.
        cfg = self._make_config("[redis]\nport = 6379\n[auth]\nenabled = true\n")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIs(cfg.get("auth", "enabled"), True)
            self.assertEqual(cfg.get("redis", "port"), 6379)

    def test_reads_from_config_file_with_percent_and_env_overrides(self) -> None:
        cfg = self._make_config(
            "[redis]\n"
            "host = redis.local\n"
            "port = 6381\n"
            "username = yeti\n"
            "password = file%pass@1\n"
            "database = 3\n"
        )
        with mock.patch.dict(os.environ, _clean_redis_env(), clear=True):
            self.assertEqual(
                cfg.redis_url(), "redis://yeti:file%25pass%401@redis.local:6381/3"
            )

        env = _clean_redis_env() | {"YETI_REDIS_PASSWORD": "envpass"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(cfg.redis_url(), "redis://yeti:envpass@redis.local:6381/3")

    def test_host_already_containing_port_not_duplicated(self) -> None:
        cfg = self._make_config()
        env = _clean_redis_env() | {
            "YETI_REDIS_HOST": "redis:6380",
            "YETI_REDIS_PORT": "6379",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(cfg.redis_url(), "redis://redis:6380/")

        env_ipv6_with_port = _clean_redis_env() | {
            "YETI_REDIS_HOST": "[::1]:6380",
            "YETI_REDIS_PORT": "6379",
        }
        with mock.patch.dict(os.environ, env_ipv6_with_port, clear=True):
            self.assertEqual(cfg.redis_url(), "redis://[::1]:6380/")

        env_ipv6_no_port = _clean_redis_env() | {
            "YETI_REDIS_HOST": "[::1]",
            "YETI_REDIS_PORT": "6379",
        }
        with mock.patch.dict(os.environ, env_ipv6_no_port, clear=True):
            self.assertEqual(cfg.redis_url(), "redis://[::1]:6379/")
