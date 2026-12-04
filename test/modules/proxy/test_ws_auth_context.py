import base64
import hashlib
import os
import socket
import time
from pathlib import Path

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.cmodules import ensure_built

from .env import TCPFaker


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
REPO_ROOT = Path(__file__).resolve().parents[3]


class _WsAuthBackend(TCPFaker):
    """Raw WebSocket endpoint that records the upgrade request and answers
    with a valid 101 response."""

    def __init__(self, host, port, name="ws-auth-backend"):
        super().__init__(host, port)
        self._name = name
        self.backend_connections = 0
        self.requests = []

    def clear(self):
        self.backend_connections = 0
        self.requests.clear()

    def _handle_connection(self, connection, read_buffer):
        self.backend_connections += 1
        data = b""
        connection.settimeout(2)
        while b"\r\n\r\n" not in data and len(data) < 65536:
            try:
                chunk = connection.recv(read_buffer)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk

        self.requests.append(data)
        accept = ""
        for line in data.split(b"\r\n"):
            if line.lower().startswith(b"sec-websocket-key:"):
                key = line.split(b":", 1)[1].strip().decode("ascii")
                digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
                accept = base64.b64encode(digest).decode("ascii")
                break

        response = (
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            + f"Sec-WebSocket-Accept: {accept}\r\n".encode("ascii")
            + b"\r\n"
        )
        connection.sendall(response)
        time.sleep(0.1)
        try:
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _read_headers(sock, timeout=10):
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n\r\n", 1)[0]


def _ws_upgrade(env, path="/ws-auth", username=None, password="secret",
                mode=None):
    host = f"test-wsauth.{env.http_tld}"
    sock = socket.create_connection(("127.0.0.1", int(env.http_port)),
                                    timeout=10)
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{env.http_port}\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        f"Sec-WebSocket-Key: {WS_KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
    )
    if username is not None:
        credentials = base64.b64encode(
            f"{username}:{password}".encode("utf-8")).decode("ascii")
        request += f"Authorization: Basic {credentials}\r\n"
    if mode is not None:
        request += f"X-WSAuth-Test-Mode: {mode}\r\n"
    request += "\r\n"
    sock.sendall(request.encode("utf-8"))
    return sock, _read_headers(sock)


def _status(headers):
    return int(headers.splitlines()[0].split()[1])


def _ignore_expected_auth_logs(env):
    env.httpd_error_log.ignore_recent(
        lognos=["AH10711", "AH10712"],
        matches=[
            r".*WebSocket upgrade authentication revalidation.*",
            r".*WebSocket upgrade denied.*",
        ],
    )


class TestProxyWsAuthContext:

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_wstunnel"),
                    "need mod_proxy_wstunnel for this",
                    dep="mod_proxy_wstunnel",
                    detected=f"no mod_proxy_wstunnel.so in "
                             f"{env.libexec_dir}")
        env.require(env.has_shared_module("authn_file"),
                    "need mod_authn_file for Basic authentication",
                    dep="mod_authn_file")

        test_module = ensure_built(
            Path(__file__).parent / "mod_wsauth_test",
            "wsauth_test",
            env.apxs,
            include_dirs=[REPO_ROOT / "include"],
        )

        backend = _WsAuthBackend("127.0.0.1", int(env.ws_port))
        backend.start()

        password_file = os.path.join(env.server_dir, "ws-auth.passwd")
        password_hash = base64.b64encode(
            hashlib.sha1(b"secret").digest()).decode("ascii")
        with open(password_file, "w", encoding="ascii") as handle:
            handle.write(f"alice:{{SHA}}{password_hash}\n")

        wstunnel_path = (
            f"{env.libexec_dir}/mod_proxy_wstunnel.so").replace("\\", "/")
        authn_file_path = (
            f"{env.libexec_dir}/mod_authn_file.so").replace("\\", "/")

        conf = HttpdConf(env)
        conf.add([
            f'LoadModule proxy_wstunnel_module "{wstunnel_path}"',
            f'LoadModule authn_file_module "{authn_file_path}"',
            f'LoadModule wsauth_test_module "{test_module}"',
        ])
        conf.start_vhost(domains=[f"test-wsauth.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add([
            "ProxyWebsocketFallbackToProxyHttp Off",
            "ProxyWebsocketAuthContext On",
            "ProxyWebsocketAuthRecheck On",
            "",
            "<Location /ws-anon>",
            "    ProxyWebsocketAuthContext On",
            f"    ProxyPass ws://127.0.0.1:{env.ws_port}/ws",
            "</Location>",
            "",
            "<Location /ws-auth>",
            "    AuthType Basic",
            '    AuthName "WebSocket Auth Realm"',
            f"    AuthUserFile {password_file}",
            "    Require user alice",
            "    ProxyWebsocketAuthContext On",
            f"    ProxyPass ws://127.0.0.1:{env.ws_port}/ws",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

        yield backend

        backend.stop()

    def test_ws_auth_01_anonymous_upgrade_is_rejected(self, env,
                                                       _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, path="/ws-anon")
        try:
            assert _status(headers) == 401, headers
        finally:
            sock.close()
        assert backend.backend_connections == before
        assert backend.requests == []
        _ignore_expected_auth_logs(env)

    def test_ws_auth_02_valid_context_is_inherited(self, env,
                                                     _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, username="alice")
        try:
            assert headers.startswith(b"HTTP/1.1 101"), headers
        finally:
            sock.close()

        deadline = time.time() + 5
        while backend.backend_connections < before + 1 and time.time() < deadline:
            time.sleep(0.05)
        assert backend.backend_connections == before + 1
        assert len(backend.requests) == 1
        request = backend.requests[0]
        assert b"Upgrade: websocket" in request
        assert b"Authorization: Basic " in request
        expected_credentials = base64.b64encode(b"alice:secret")
        assert expected_credentials in request

    def test_ws_auth_03_expired_context_is_rejected(self, env,
                                                     _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, username="alice",
                                    mode="expired")
        try:
            assert _status(headers) == 401, headers
        finally:
            sock.close()
        assert backend.backend_connections == before
        _ignore_expected_auth_logs(env)

    def test_ws_auth_04_revoked_permission_is_rejected(self, env,
                                                       _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, username="alice",
                                    mode="revoked-set")
        try:
            assert _status(headers) == 403, headers
        finally:
            sock.close()
        assert backend.backend_connections == before
        _ignore_expected_auth_logs(env)

    def test_ws_auth_05_changed_subject_is_rejected(self, env,
                                                    _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, username="alice",
                                    mode="identity")
        try:
            assert _status(headers) == 403, headers
        finally:
            sock.close()
        assert backend.backend_connections == before
        _ignore_expected_auth_logs(env)

    def test_ws_auth_06_builtin_recheck_uses_existing_auth_modules(
            self, env, _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sock, headers = _ws_upgrade(env, username="alice",
                                    mode="builtin")
        try:
            assert headers.startswith(b"HTTP/1.1 101"), headers
        finally:
            sock.close()

        deadline = time.time() + 5
        while backend.backend_connections < before + 1 and time.time() < deadline:
            time.sleep(0.05)
        assert backend.backend_connections == before + 1
        assert len(backend.requests) == 1
        assert b"Authorization: Basic " in backend.requests[0]

    def test_ws_auth_07_repeated_upgrades_are_independent(self, env,
                                                          _class_scope):
        backend = _class_scope
        backend.clear()
        before = backend.backend_connections
        sockets = []
        try:
            for _ in range(2):
                sock, headers = _ws_upgrade(env, username="alice")
                sockets.append(sock)
                assert headers.startswith(b"HTTP/1.1 101"), headers
        finally:
            for sock in sockets:
                sock.close()

        deadline = time.time() + 5
        while backend.backend_connections < before + 2 and time.time() < deadline:
            time.sleep(0.05)
        assert backend.backend_connections == before + 2
        assert len(backend.requests) == 2
        assert all(b"Upgrade: websocket" in request
                   for request in backend.requests)
