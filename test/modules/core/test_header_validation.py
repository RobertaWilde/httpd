import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# The central response header validation API, obs-fold normalization and
# the LimitResponseFieldSize directive are new on trunk.
pytestmark = not_backported("gh-69553", "response header validation and "
                                        "LimitResponseFieldSize")


class TestResponseHeaderValidation:
    """Response splitting defenses: name/value whitelist, obs-fold
    normalization, rejection with logging, and the response field size
    limit. Every check runs before the header is written."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.add_vhost_test1()
        conf.add([
            # The request parser rejects raw control bytes, so inject into
            # the response through mod_headers expression unescaping, the
            # same channel the existing strict conformance tests use.
            "Header set X-Inject \"expr=%{unescape:%{req:X-Inject}}\"",
        ])
        conf.install()
        assert env.apache_restart() == 0

    def test_core_hdr_001_clean_header_passes(self, env):
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", "X-Inject: plain%20value"])
        assert r.response["status"] == 200
        assert r.response["header"]["x-inject"] == "plain value"

    @pytest.mark.parametrize("bad_value", [
        "a%0Dbare-cr",      # bare CR
        "a%0Abare-lf",      # bare LF
        "a%0D%0Asplit:%20x",  # CRLF without folding whitespace
        "a%0D%0Ax",         # CRLF followed by a non-whitespace byte
        "a%0A%0D%20mixed",  # LF then CR, no fold
        "a%0D%0D%0A%20mixed",  # double CR before the fold
        "trailing%0D%0A",   # CRLF at the very end, no continuation
        "ctrl%01",          # another C0 control character
        "del%7F",           # DEL is a control character
    ])
    def test_core_hdr_002_illegal_values_rejected(self, env, bad_value):
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", f"X-Inject: {bad_value}"])
        assert r.response["status"] == 500
        env.httpd_error_log.ignore_recent(lognos=["AH02430"])

    def test_core_hdr_003_obs_fold_is_normalized(self, env):
        # A well-formed obs-fold (CRLF + SP/HT) is unfolded to one space
        # instead of splitting the response.
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=[
            "--http1.1",
            "-H", "X-Inject: line1%0D%0A%09line2",
        ])
        assert r.response["status"] == 200
        assert r.response["header"]["x-inject"] == "line1 line2"

    def test_core_hdr_004_tab_inside_value_kept(self, env):
        # A plain tab is field content and stays untouched.
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1", "-H", "X-Inject: a%09b"])
        assert r.response["status"] == 200
        assert r.response["header"]["x-inject"] == "a\tb"

    def test_core_hdr_005_mixed_fold_and_bare_newline_rejected(self, env):
        # One valid fold followed by a bare LF: the whole field is rejected.
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=[
            "--http1.1",
            "-H", "X-Inject: fold%0D%0A%20ok%0Abare",
        ])
        assert r.response["status"] == 500
        env.httpd_error_log.ignore_recent(lognos=["AH02430"])

    def test_core_hdr_006_multiple_folds_all_normalized(self, env):
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=[
            "--http1.1",
            "-H", "X-Inject: a%0D%0A%20b%0D%0A%09c",
        ])
        assert r.response["status"] == 200
        assert r.response["header"]["x-inject"] == "a b c"


class TestResponseHeaderSizeLimit:
    """LimitResponseFieldSize boundary behavior."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.add_vhost_test1()
        conf.add([
            # large enough for every standard response header, small
            # enough to bound the injected test header below
            "LimitResponseFieldSize 256",
            "Header set X-Inject \"expr=%{unescape:%{req:X-Payload}}\"",
        ])
        conf.install()
        assert env.apache_restart() == 0

    def test_core_hdr_010_value_at_limit_accepted(self, env):
        payload = "%78" * 256  # decodes to exactly 256 'x' bytes
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", f"X-Payload: {payload}"])
        assert r.response["status"] == 200
        assert r.response["header"]["x-inject"] == "x" * 256

    def test_core_hdr_011_value_over_limit_rejected(self, env):
        # percent-encoded so the request header stays under the request
        # field size while the decoded response value is 257 bytes (> 256)
        payload = "%78" * 257
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", f"X-Payload: {payload}"])
        assert r.response["status"] == 500
        env.httpd_error_log.ignore_recent(lognos=["AH10712"])


class TestResponseHeaderSizeLimitDisabled:
    """LimitResponseFieldSize 0 turns the response size check off while
    the character whitelist stays in force."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.add_vhost_test1()
        conf.add([
            "LimitResponseFieldSize 0",
            "Header set X-Inject \"expr=%{unescape:%{req:X-Payload}}\"",
        ])
        conf.install()
        assert env.apache_restart() == 0

    def test_core_hdr_012_limit_zero_accepts_long_value(self, env):
        # Percent-encoded bytes keep the request header small while the
        # decoded response value is far over the default field size.
        # 2000 encoded bytes on the wire, 1000 'y' bytes after unescaping:
        # under the request field size, over the default response limit.
        payload = "%79" * 1000
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", f"X-Payload: {payload}"])
        assert r.response["status"] == 200
        assert len(r.response["header"]["x-inject"]) == 1000

    def test_core_hdr_013_limit_zero_still_rejects_newline(self, env):
        url = env.mkurl("http", "test1", "/index.html")
        r = env.curl_get(url, options=["--http1.1",
                                       "-H", "X-Payload: a%0Ab"])
        assert r.response["status"] == 500
        env.httpd_error_log.ignore_recent(lognos=["AH02430"])
