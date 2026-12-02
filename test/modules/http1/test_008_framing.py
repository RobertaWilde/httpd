"""Conflict handling for request framing headers.

A request that carries conflicting length signals (duplicate
Content-Length, both Content-Length and Transfer-Encoding, or an
obfuscated Transfer-Encoding list) can make a front gateway and httpd
frame the body differently, which is the HTTP request smuggling shape.

These tests exercise the ``HttpFramingPolicy`` directive:

* the three required conflict message classes (double Content-Length,
  TE+CL, encoding obfuscation) are answered with 400 and a specific
  reason, the connection is closed and any pipelined second request is
  never answered;
* the strict policy is the built-in default and can be selected
  explicitly;
* normal single-framing requests (plain Content-Length, plain and
  case-variant chunked) keep working;
* ``HttpFramingPolicy Normalize`` preserves the historical RFC 9112
  precedence behaviour (Transfer-Encoding wins, Content-Length removed)
  for the TE+CL shape while duplicate Content-Length stays rejected.
"""

import re
import socket

import pytest

from pyhttpd.backport import not_backported

from .env import H1Conf

pytestmark = not_backported(
    "gh-65609", "HttpFramingPolicy conflicting framing rejection")


def _raw_request(env, raw_request, timeout=4.0):
    """Send a raw HTTP/1.x message and return everything the server
    answers until EOF or a read timeout."""
    port = int(env.http_port)
    if isinstance(raw_request, str):
        raw_request = raw_request.encode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(raw_request)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        sock.settimeout(timeout)
        chunks = []
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode("latin-1", "replace")


def _status(resp):
    first_line = resp.splitlines()[0] if resp.splitlines() else ""
    match = re.match(r"^HTTP/1\.[01] (\d{3})", first_line)
    return int(match.group(1)) if match else None


def _head(resp):
    return resp.split("\r\n\r\n", 1)[0]


HOST = "Host: localhost\r\n"

DOUBLE_CL_CONFLICT = (
    "POST /index.html HTTP/1.1\r\n" + HOST +
    "Content-Length: 4\r\nContent-Length: 5\r\n"
    "Connection: close\r\n\r\naaaa")

DOUBLE_CL_IDENTICAL = (
    "POST /index.html HTTP/1.1\r\n" + HOST +
    "Content-Length: 5, 5\r\nConnection: close\r\n\r\n")

TE_CL_CHUNKED = (
    "POST /index.html HTTP/1.1\r\n" + HOST +
    "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n"
    "Connection: close\r\n\r\n0\r\n\r\n")


class TestFramingStrict:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = H1Conf(env)
        conf.add(["HttpFramingPolicy Strict"])
        conf.install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize(["payload", "reason", "logtoken"], [
        # Class 1: two Content-Length fields with different values.
        (DOUBLE_CL_CONFLICT,
         "Multiple Content-Length", "duplicate-content-length"),
        # Class 1: a single comma-separated list (merged duplicate fields).
        (DOUBLE_CL_IDENTICAL,
         "Multiple Content-Length",
         "duplicate-content-length-identical"),
        # Class 2: Transfer-Encoding: chunked together with Content-Length.
        (TE_CL_CHUNKED,
         "Both Transfer-Encoding and Content-Length",
         "transfer-encoding-content-length"),
        # Class 3: encoding obfuscation / ambiguous transfer coding lists.
        ("POST /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: ,chunked\r\nConnection: close\r\n\r\n",
         "Transfer-Encoding header is malformed",
         "ambiguous-transfer-encoding"),
        ("POST /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: chunked, gzip\r\nConnection: close\r\n\r\n",
         "Transfer-Encoding header is malformed",
         "ambiguous-transfer-encoding"),
        ("POST /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: chunked,\r\nConnection: close\r\n\r\n",
         "Transfer-Encoding header is malformed",
         "ambiguous-transfer-encoding"),
        ("POST /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: xchunked\r\nConnection: close\r\n\r\n",
         "Transfer-Encoding header is malformed",
         "ambiguous-transfer-encoding"),
    ])
    def test_conflicting_framing_rejected(self, env, payload, reason,
                                          logtoken):
        log_pos = env.httpd_error_log.current_pos()
        resp = _raw_request(env, payload)
        assert _status(resp) == 400, resp[:600]
        assert reason in resp, resp[:600]
        assert "Connection: close" in _head(resp)
        assert env.httpd_error_log.wait_for(
            re.compile(r".*AH10707.*" + re.escape(logtoken)),
            log_pos, timeout=5)

    def test_pipelined_smuggled_request_not_answered(self, env):
        payload = (
            "POST /index.html HTTP/1.1\r\n" + HOST +
            "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n"
            "0\r\n\r\n"
            "GET /smuggled-second-request HTTP/1.1\r\n" + HOST +
            "Connection: close\r\n\r\n")
        resp = _raw_request(env, payload)
        status_lines = [line for line in resp.splitlines()
                        if line.startswith("HTTP/")]
        assert len(status_lines) == 1, resp[:600]
        assert status_lines[0] == "HTTP/1.1 400 Bad Request"

    @pytest.mark.parametrize(["payload", "marker"], [
        ("GET /index.html HTTP/1.1\r\n" + HOST +
         "Connection: close\r\n\r\n", "mod_h2 test site generic"),
        ("GET /index.html HTTP/1.1\r\n" + HOST +
         "Content-Length: 0\r\nConnection: close\r\n\r\n",
         "mod_h2 test site generic"),
        ("POST /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
         "5\r\nhello\r\n0\r\n\r\n", "mod_h2 test site generic"),
        # Case-insensitive chunked spelling is normalized, not rejected.
        ("GET /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: Chunked\r\nConnection: close\r\n\r\n"
         "0\r\n\r\n", "mod_h2 test site generic"),
        # Repeated clean chunked codings remain unambiguous.
        ("GET /index.html HTTP/1.1\r\n" + HOST +
         "Transfer-Encoding: chunked, chunked\r\n"
         "Connection: close\r\n\r\n0\r\n\r\n",
         "mod_h2 test site generic"),
    ])
    def test_normal_framing_unaffected(self, env, payload, marker):
        resp = _raw_request(env, payload)
        assert _status(resp) == 200, resp[:600]
        assert marker in resp


class TestFramingDefaultPolicy:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        # No HttpFramingPolicy and no HttpProtocolOptions: the secure
        # strict behaviour must be the built-in default.
        H1Conf(env).install()
        assert env.apache_restart() == 0

    def test_te_cl_rejected_without_configuration(self, env):
        resp = _raw_request(env, TE_CL_CHUNKED)
        assert _status(resp) == 400, resp[:600]
        assert "Both Transfer-Encoding and Content-Length" in resp

    def test_double_cl_rejected_without_configuration(self, env):
        resp = _raw_request(env, DOUBLE_CL_CONFLICT)
        assert _status(resp) == 400, resp[:600]
        assert "Multiple Content-Length" in resp

    def test_plain_get_still_works_by_default(self, env):
        resp = _raw_request(env,
                            "GET /index.html HTTP/1.1\r\n" + HOST +
                            "Connection: close\r\n\r\n")
        assert _status(resp) == 200, resp[:600]
        assert "mod_h2 test site generic" in resp


class TestFramingNormalizeCompat:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = H1Conf(env)
        conf.add_vhost_cgi()
        conf.add(["HttpFramingPolicy Normalize"])
        conf.install()
        assert env.apache_restart() == 0

    def test_te_cl_normalized_and_chunked_body_parsed(self, env):
        body = b"FRAMING-ECHO-SENTINEL-65609"
        chunked_body = (("%x\r\n" % len(body)).encode("ascii")
                        + body + b"\r\n0\r\n\r\n")
        cgi_host = "Host: cgi.%s\r\n" % env.http_tld
        payload = (
            "POST /h1test/echo HTTP/1.1\r\n"
            + cgi_host
            # Deliberately wrong length: Normalize drops CL and uses TE.
            + "Content-Length: 999\r\n"
            + "Transfer-Encoding: chunked\r\n"
            + "Connection: close\r\n\r\n"
        ).encode("ascii") + chunked_body
        log_pos = env.httpd_error_log.current_pos()
        resp = _raw_request(env, payload, timeout=6.0)
        assert _status(resp) == 200, resp[:800]
        assert "FRAMING-ECHO-SENTINEL-65609" in resp
        assert env.httpd_error_log.wait_for(
            re.compile(r".*AH10707.*HttpFramingPolicy Normalize"),
            log_pos, timeout=5)

    def test_double_cl_still_rejected_in_normalize(self, env):
        resp = _raw_request(env, DOUBLE_CL_CONFLICT)
        assert _status(resp) == 400, resp[:600]
        assert "Multiple Content-Length" in resp

    def test_plain_request_still_works_in_normalize(self, env):
        # add_vhost_cgi() installs the first vhost on the http port with
        # the cgi document root; address the template's default-named
        # vhost (DocumentRoot htdocs with index.html) by its ServerName.
        resp = _raw_request(env,
                            "GET /index.html HTTP/1.1\r\n"
                            "Host: %s\r\n" % env.http_tld +
                            "Connection: close\r\n\r\n")
        assert _status(resp) == 200, resp[:600]
        assert "mod_h2 test site generic" in resp
