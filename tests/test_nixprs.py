#!/usr/bin/env python3
"""Tests for the best-effort nixpkgs PR enrichment."""

import io
import json
from pathlib import Path

import pytest
import requests
import urllib3

from flakevuln import http_cache, nixprs


def test_enrich_annotates_non_whitelisted():
    queried = []

    def fake_fetcher(query, token, sleeper):
        queried.append(query)
        return [f"https://github.com/NixOS/nixpkgs/pull/{len(queried)}"]

    findings = [
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
        {"vuln_id": "CVE-2", "package": "b", "whitelist": True},
        {"vuln_id": "CVE-3", "package": "c", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(findings, token="t", fetcher=fake_fetcher)

    assert ok is True
    assert queried == [
        "repo:NixOS/nixpkgs is:pr CVE-1",
        "repo:NixOS/nixpkgs is:pr CVE-3",
    ]
    assert findings[0]["nixpkgs_pr"].startswith(
        "https://github.com/NixOS/nixpkgs/pull/"
    )
    assert "nixpkgs_pr" not in findings[1]
    assert findings[3]["nixpkgs_pr"] == findings[0]["nixpkgs_pr"]


def test_enrich_skips_excluded_packages():
    queried = []

    def fake_fetcher(query, token, sleeper):
        queried.append(query)
        return ["https://github.com/NixOS/nixpkgs/pull/1"]

    findings = [
        {"vuln_id": "CVE-1", "package": "linux", "whitelist": False},
        {"vuln_id": "CVE-2", "package": "openssl", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(
        findings,
        token="t",
        exclude_packages=["linux"],
        fetcher=fake_fetcher,
    )

    assert ok is True
    assert queried == ["repo:NixOS/nixpkgs is:pr CVE-2"]
    assert "nixpkgs_pr" not in findings[0]
    assert findings[1]["nixpkgs_pr"].endswith("/pull/1")


def test_enrich_is_non_fatal_on_error():
    queried = []

    def boom(query, token, sleeper):
        queried.append(query)
        raise RuntimeError("rate limited")

    findings = [
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "b", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "c", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(findings, token="", fetcher=boom)

    # The run completes; failures are reported via the return value, not raised.
    assert ok is False
    # A failed id is retried once, then given up on for the rest of the run.
    assert queried == [
        "repo:NixOS/nixpkgs is:pr CVE-1",
        "repo:NixOS/nixpkgs is:pr CVE-1",
    ]
    assert "nixpkgs_pr" not in findings[0]
    assert "nixpkgs_pr" not in findings[1]
    assert "nixpkgs_pr" not in findings[2]


def test_enrich_retries_same_vuln_id_after_failure():
    queried = []

    def flaky(query, token, sleeper):
        queried.append(query)
        if len(queried) == 1:
            raise RuntimeError("rate limited")
        return ["https://github.com/NixOS/nixpkgs/pull/1"]

    findings = [
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "b", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "c", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(findings, token="t", fetcher=flaky)

    # One failure, one success, then the cached success is reused; every
    # eligible finding has a lookup result after backfill.
    assert ok is True
    assert queried == [
        "repo:NixOS/nixpkgs is:pr CVE-1",
        "repo:NixOS/nixpkgs is:pr CVE-1",
    ]
    # The finding that hit the failure is backfilled from the later success.
    assert findings[0]["nixpkgs_pr"].endswith("/pull/1")
    assert findings[1]["nixpkgs_pr"] == findings[0]["nixpkgs_pr"]
    assert findings[2]["nixpkgs_pr"] == findings[0]["nixpkgs_pr"]


@pytest.mark.parametrize(
    "vuln_id",
    [
        "CVE-2026-0001",
        "OSV-2026-1",
        "GHSA-abcd-1234-wxyz",
        "PYSEC-2026-1",
        pytest.param("A" * 64, id="longest"),
    ],
)
def test_enrich_searches_plain_vuln_ids(vuln_id):
    queried = []

    def fake_fetcher(query, token, sleeper):
        queried.append(query)
        return ["https://github.com/NixOS/nixpkgs/pull/1"]

    findings = [{"vuln_id": vuln_id, "package": "a", "whitelist": False}]

    assert nixprs.enrich_actionable(findings, token="t", fetcher=fake_fetcher) is True
    assert queried == [f"repo:NixOS/nixpkgs is:pr {vuln_id}"]


@pytest.mark.parametrize(
    "vuln_id",
    [
        "CVE-2026-0001 repo:example/other",
        "CVE-2026-0001\trepo:example/other",
        "CVE-2026-0001\n",
        "repo:example/other",
        "org:example",
        '"CVE-2026-0001"',
        "-CVE-2026-0001",
        "(CVE-2026-0001)",
        " ",
        pytest.param("A" * 65, id="too-long"),
        pytest.param("x y" * 1000, id="long-with-spaces"),
    ],
)
def test_enrich_never_searches_unexpected_vuln_ids(caplog, vuln_id):
    queried = []

    def fake_fetcher(query, token, sleeper):
        queried.append(query)
        return ["https://github.com/NixOS/nixpkgs/pull/1"]

    findings = [
        {"vuln_id": vuln_id, "package": "a", "whitelist": False},
        {"vuln_id": vuln_id, "package": "b", "whitelist": False},
        {"vuln_id": "CVE-2026-0002", "package": "c", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(findings, token="t", fetcher=fake_fetcher)

    # The report must say the lookup was partial, and other ids still resolve.
    assert ok is False
    assert queried == ["repo:NixOS/nixpkgs is:pr CVE-2026-0002"]
    assert "nixpkgs_pr" not in findings[0]
    assert "nixpkgs_pr" not in findings[1]
    assert findings[2]["nixpkgs_pr"].endswith("/pull/1")
    assert caplog.text.count("unexpected vulnerability id") == 1
    assert len(caplog.messages[0]) < 200


def test_enrich_backfill_skips_whitelisted_and_excluded():
    def flaky(query, token, sleeper):
        if "CVE-1" in query:
            raise RuntimeError("rate limited")
        return ["https://github.com/NixOS/nixpkgs/pull/1"]

    findings = [
        {"vuln_id": "CVE-1", "package": "linux", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "a", "whitelist": True},
        {"vuln_id": "CVE-2", "package": "b", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(
        findings,
        token="t",
        exclude_packages=["linux"],
        fetcher=flaky,
    )

    # CVE-1 is never queried, so neither ineligible finding is annotated.
    assert ok is True
    assert "nixpkgs_pr" not in findings[0]
    assert "nixpkgs_pr" not in findings[1]
    assert findings[2]["nixpkgs_pr"].endswith("/pull/1")


def test_default_fetcher_retries_then_gives_up_on_rate_limit(monkeypatch):
    class FakeResponse:
        def __init__(self):
            self.status_code = 403
            self.text = "rate limit exceeded"
            self.headers = {}

        def raise_for_status(self):
            raise requests.HTTPError("rate limit exceeded")

    class FakeSession:
        def __init__(self):
            self.calls = 0

        def get(self, url, timeout):
            self.calls += 1
            return FakeResponse()

    session = FakeSession()

    slept = []

    try:
        nixprs._default_fetcher("q", token="t", sleeper=slept.append, session=session)
    except requests.HTTPError:
        raised = True
    else:
        raised = False

    # Retries twice (sleeping between) then re-raises on the final attempt.
    assert raised is True
    assert session.calls == 3
    assert slept == [
        nixprs.DEFAULT_RATE_LIMIT_RETRY_DELAY,
        nixprs.DEFAULT_RATE_LIMIT_RETRY_DELAY * 2,
    ]


def test_default_fetcher_prefers_retry_after_header():
    class FakeResponse:
        def __init__(self):
            self.status_code = 429
            self.text = "secondary rate limit exceeded"
            self.headers = {"retry-after": "7"}

        def raise_for_status(self):
            raise requests.HTTPError("rate limit exceeded")

    class FakeSession:
        def __init__(self):
            self.calls = 0

        def get(self, url, timeout):
            self.calls += 1
            return FakeResponse()

    session = FakeSession()
    slept = []

    try:
        nixprs._default_fetcher("q", token="t", sleeper=slept.append, session=session)
    except requests.HTTPError:
        raised = True
    else:
        raised = False

    assert raised is True
    assert session.calls == 3
    assert slept == [7, 7]


def test_default_fetcher_caps_large_retry_after_header():
    class FakeResponse:
        def __init__(self):
            self.status_code = 429
            self.text = "secondary rate limit exceeded"
            self.headers = {"retry-after": "999"}

        def raise_for_status(self):
            raise requests.HTTPError("rate limit exceeded")

    class FakeSession:
        def __init__(self):
            self.calls = 0

        def get(self, url, timeout):
            self.calls += 1
            return FakeResponse()

    session = FakeSession()
    slept = []

    try:
        nixprs._default_fetcher("q", token="t", sleeper=slept.append, session=session)
    except requests.HTTPError:
        raised = True
    else:
        raised = False

    assert raised is True
    assert session.calls == 3
    assert slept == [nixprs.MAX_RATE_LIMIT_RETRY_DELAY] * 2


def test_default_fetcher_uses_rate_limit_reset_header(monkeypatch):
    class FakeResponse:
        def __init__(self):
            self.status_code = 403
            self.text = "API rate limit exceeded"
            self.headers = {
                "x-ratelimit-remaining": "0",
                "x-ratelimit-reset": "105",
            }

        def raise_for_status(self):
            raise requests.HTTPError("rate limit exceeded")

    class FakeSession:
        def __init__(self):
            self.calls = 0

        def get(self, url, timeout):
            self.calls += 1
            return FakeResponse()

    session = FakeSession()
    slept = []
    monkeypatch.setattr(nixprs.time, "time", lambda: 100)

    try:
        nixprs._default_fetcher("q", token="t", sleeper=slept.append, session=session)
    except requests.HTTPError:
        raised = True
    else:
        raised = False

    assert raised is True
    assert session.calls == 3
    assert slept == [5, 5]


def test_default_fetcher_caps_large_rate_limit_reset_header(monkeypatch):
    class FakeResponse:
        def __init__(self):
            self.status_code = 403
            self.text = "API rate limit exceeded"
            self.headers = {
                "x-ratelimit-remaining": "0",
                "x-ratelimit-reset": "10000",
            }

        def raise_for_status(self):
            raise requests.HTTPError("rate limit exceeded")

    class FakeSession:
        def __init__(self):
            self.calls = 0

        def get(self, url, timeout):
            self.calls += 1
            return FakeResponse()

    session = FakeSession()
    slept = []
    monkeypatch.setattr(nixprs.time, "time", lambda: 100)

    try:
        nixprs._default_fetcher("q", token="t", sleeper=slept.append, session=session)
    except requests.HTTPError:
        raised = True
    else:
        raised = False

    assert raised is True
    assert session.calls == 3
    assert slept == [nixprs.MAX_RATE_LIMIT_RETRY_DELAY] * 2


def test_default_fetcher_quotes_query_text_tightly(monkeypatch):
    captured = {}

    class FakeResponse:
        status_code = 200
        text = '{"items": [], "incomplete_results": false}'

        def json(self):
            return {"items": [], "incomplete_results": False}

        def raise_for_status(self):
            return None

    class FakeSession:
        headers = {}

        def get(self, url, timeout):
            captured["url"] = url
            captured["headers"] = dict(self.headers)
            captured["timeout"] = timeout
            return FakeResponse()

        def close(self):
            return None

    session = FakeSession()

    def fake_create_session(token):
        session.headers = {"Authorization": f"Bearer {token}"}
        return session

    monkeypatch.setattr(nixprs, "_create_github_session", fake_create_session)

    urls = nixprs._default_fetcher(
        "repo:NixOS/nixpkgs is:pr CVE/2024-1", token="t", sleeper=lambda _s: None
    )

    assert urls == []
    assert urls.complete is True
    assert "repo%3ANixOS%2Fnixpkgs%20is%3Apr%20CVE%2F2024-1" in captured["url"]
    assert captured["headers"]["Authorization"] == "Bearer t"
    assert captured["timeout"] == nixprs.REQUEST_TIMEOUT


def test_create_github_session_uses_shared_sbomnix_http_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", tmp_path.as_posix())

    session = nixprs._create_github_session("secret-token")
    try:
        assert Path(session.cache.db_path) == (
            tmp_path / "sbomnix" / "http_cache.sqlite"
        )
        assert session.headers["Authorization"] == "Bearer secret-token"
        assert session.expire_after == nixprs.GITHUB_API_CACHE_SECONDS
    finally:
        session.close()


def test_create_github_session_uses_higher_budget_with_token(monkeypatch):
    captured = []

    class FakeSession:
        def __init__(self):
            self.headers = {}

    def fake_create_cached_limited_session(**kwargs):
        captured.append(kwargs)
        return FakeSession()

    monkeypatch.setattr(
        nixprs, "create_cached_limited_session", fake_create_cached_limited_session
    )

    anon = nixprs._create_github_session("")
    auth = nixprs._create_github_session("secret-token")

    assert isinstance(anon, FakeSession)
    assert isinstance(auth, FakeSession)
    assert captured[0]["per_minute"] == nixprs.ANON_SEARCH_REQUESTS_PER_MINUTE
    assert captured[0]["per_second"] == nixprs.SEARCH_REQUESTS_PER_SECOND
    assert captured[0]["filter_fn"] is nixprs._cache_complete_search_response
    assert captured[0]["strip_vary_headers"] == ("Authorization",)
    assert "Authorization" not in anon.headers
    assert captured[1]["per_minute"] == nixprs.AUTH_SEARCH_REQUESTS_PER_MINUTE
    assert captured[1]["per_second"] == nixprs.SEARCH_REQUESTS_PER_SECOND
    assert captured[1]["filter_fn"] is nixprs._cache_complete_search_response
    assert captured[1]["strip_vary_headers"] == ("Authorization",)
    assert auth.headers["Authorization"] == "Bearer secret-token"


def _search_body(items, *, incomplete=False):
    """Encode a GitHub issues search payload as JSON bytes."""
    return json.dumps({"items": items, "incomplete_results": incomplete}).encode()


def _pr_item(number, repo="NixOS/nixpkgs"):
    """Build a minimal GitHub PR search result item."""
    return {
        "html_url": f"https://github.com/{repo}/pull/{number}",
        "repository_url": f"https://api.github.com/repos/{repo}",
    }


def _json_response(payload, *, status_code=200):
    """Build a Response object containing JSON or raw bytes."""
    body = (
        payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    )
    response = requests.Response()
    response.status_code = status_code
    response.headers["Content-Type"] = "application/json"
    response._content = body
    response._content_consumed = True
    return response


class _StubGitHubAdapter(requests.adapters.BaseAdapter):
    """In-memory adapter mimicking GitHub's Vary: Authorization response."""

    def __init__(self, bodies=None, *, status_code=200):
        self.calls = 0
        self.bodies = (
            (_search_body([{"html_url": "https://github.com/NixOS/nixpkgs/pull/123"}]),)
            if bodies is None
            else tuple(bodies)
        )
        self.status_code = status_code

    def send(self, request, **kwargs):
        self.calls += 1
        index = min(self.calls - 1, len(self.bodies) - 1)
        body = self.bodies[index]
        headers = {
            "Content-Type": "application/json",
            "Vary": (
                "Accept, Authorization, Cookie, X-GitHub-OTP, "
                "Accept-Encoding, Accept, X-Requested-With"
            ),
        }
        response = requests.Response()
        response.status_code = self.status_code
        response.reason = "OK"
        response.raw = urllib3.HTTPResponse(
            body=io.BytesIO(body),
            headers=headers,
            status=self.status_code,
            reason="OK",
            preload_content=False,
            request_url=request.url,
        )
        response._content = body
        response._content_consumed = True
        response.headers.update(headers)
        response.url = request.url
        response.request = request
        return response

    def close(self):
        return None


def _mount_stub_sessions(monkeypatch, adapter):
    """Wrap nixprs._create_github_session so each real session uses `adapter`."""
    real_create = nixprs._create_github_session

    def create_with_adapter(token):
        session = real_create(token)
        session.mount("https://", adapter)
        return session

    monkeypatch.setattr(nixprs, "_create_github_session", create_with_adapter)


def test_create_github_session_caches_authenticated_vary_authorization(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("XDG_CACHE_HOME", tmp_path.as_posix())
    adapter = _StubGitHubAdapter()
    query = "repo:NixOS/nixpkgs is:pr CVE-2026-0001"
    expected = ["https://github.com/NixOS/nixpkgs/pull/123"]

    session1 = nixprs._create_github_session("secret-token")
    try:
        session1.mount("https://", adapter)
        urls1 = nixprs._default_fetcher(
            query, "secret-token", lambda _s: None, session=session1
        )
    finally:
        session1.close()

    session2 = nixprs._create_github_session("secret-token")
    try:
        session2.mount("https://", adapter)
        urls2 = nixprs._default_fetcher(
            query, "secret-token", lambda _s: None, session=session2
        )
    finally:
        session2.close()

    assert urls1 == expected
    assert urls2 == expected
    assert adapter.calls == 1
    cache_db = tmp_path / "sbomnix" / "http_cache.sqlite"
    assert b"secret-token" not in cache_db.read_bytes()


def test_create_cached_limited_session_preserves_vary_by_default(tmp_path):
    adapter = _StubGitHubAdapter()
    session = http_cache.create_cached_limited_session(
        per_second=10,
        expire_after=3600,
        cache_name=str(tmp_path / "http_cache"),
    )
    try:
        session.mount("https://", adapter)
        session.headers["Authorization"] = "Bearer secret-token"
        url = "https://api.github.com/search/issues?q=CVE-2026-0001&per_page=5"
        r1 = session.get(url)
        r2 = session.get(url)
    finally:
        session.close()

    assert getattr(r1, "from_cache", False) is False
    assert getattr(r2, "from_cache", False) is False
    assert adapter.calls == 2


def test_create_cached_limited_session_respects_filter_fn(tmp_path):
    url = "https://api.github.com/search/issues?q=CVE-2026-0001&per_page=5"

    skip_adapter = _StubGitHubAdapter()
    skip_session = http_cache.create_cached_limited_session(
        per_second=10,
        expire_after=3600,
        cache_name=str(tmp_path / "skip_cache"),
        filter_fn=lambda _response: False,
        strip_vary_headers=("Authorization",),
    )
    try:
        skip_session.mount("https://", skip_adapter)
        skip_session.get(url)
        skip_session.get(url)
    finally:
        skip_session.close()
    assert skip_adapter.calls == 2

    keep_adapter = _StubGitHubAdapter()
    keep_session = http_cache.create_cached_limited_session(
        per_second=10,
        expire_after=3600,
        cache_name=str(tmp_path / "keep_cache"),
        filter_fn=lambda _response: True,
        strip_vary_headers=("Authorization",),
    )
    try:
        keep_session.mount("https://", keep_adapter)
        keep_session.get(url)
        keep_session.get(url)
    finally:
        keep_session.close()
    assert keep_adapter.calls == 1


def test_github_session_does_not_cache_incomplete_results(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", tmp_path.as_posix())
    adapter = _StubGitHubAdapter(
        bodies=[
            _search_body([_pr_item(123)], incomplete=True),
            _search_body([_pr_item(123), _pr_item(456)], incomplete=False),
        ]
    )
    _mount_stub_sessions(monkeypatch, adapter)

    findings1 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok1 = nixprs.enrich_actionable(findings1, token="secret-token")
    assert ok1 is False
    assert findings1[0]["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/123"
    assert adapter.calls == 1

    findings2 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok2 = nixprs.enrich_actionable(findings2, token="secret-token")
    assert ok2 is True
    assert findings2[0]["nixpkgs_pr"] == (
        "https://github.com/NixOS/nixpkgs/pull/123 "
        "https://github.com/NixOS/nixpkgs/pull/456"
    )
    assert adapter.calls == 2

    findings3 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok3 = nixprs.enrich_actionable(findings3, token="secret-token")
    assert ok3 is True
    assert findings3[0]["nixpkgs_pr"] == findings2[0]["nixpkgs_pr"]
    assert adapter.calls == 2

    cache_db = tmp_path / "sbomnix" / "http_cache.sqlite"
    assert b"secret-token" not in cache_db.read_bytes()


def test_github_session_does_not_cache_malformed_json_and_retry_recovers(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("XDG_CACHE_HOME", tmp_path.as_posix())
    adapter = _StubGitHubAdapter(
        bodies=[
            b"<html>bad gateway</html>",
            _search_body([_pr_item(123)], incomplete=False),
        ]
    )
    _mount_stub_sessions(monkeypatch, adapter)

    findings = [
        {"vuln_id": "CVE-2026-0001", "package": "pkg-a", "whitelist": False},
        {"vuln_id": "CVE-2026-0001", "package": "pkg-b", "whitelist": False},
    ]
    ok = nixprs.enrich_actionable(findings, token="secret-token")
    assert ok is True
    assert adapter.calls == 2
    assert findings[0]["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/123"
    assert findings[1]["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/123"

    findings_next = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok_next = nixprs.enrich_actionable(findings_next, token="secret-token")
    assert ok_next is True
    assert adapter.calls == 2
    assert findings_next[0]["nixpkgs_pr"] == (
        "https://github.com/NixOS/nixpkgs/pull/123"
    )


@pytest.mark.parametrize(
    ("items", "expected_links"),
    [
        pytest.param(
            [_pr_item(9, repo="other-org/secret-repo")],
            None,
            id="foreign-only",
        ),
        pytest.param(
            [_pr_item(123), _pr_item(9, repo="other-org/secret-repo")],
            "https://github.com/NixOS/nixpkgs/pull/123",
            id="mixed",
        ),
        pytest.param(
            [*[_pr_item(n) for n in range(1, 6)], _pr_item(9, "other-org/secret-repo")],
            " ".join(f"https://github.com/NixOS/nixpkgs/pull/{n}" for n in range(1, 6)),
            id="foreign-beyond-max-results",
        ),
    ],
)
def test_github_session_does_not_cache_non_nixpkgs_results(
    monkeypatch, tmp_path, items, expected_links
):
    monkeypatch.setenv("XDG_CACHE_HOME", tmp_path.as_posix())
    adapter = _StubGitHubAdapter(
        bodies=[
            _search_body(items, incomplete=False),
            _search_body([_pr_item(999)], incomplete=False),
        ]
    )
    _mount_stub_sessions(monkeypatch, adapter)

    findings1 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok1 = nixprs.enrich_actionable(findings1, token="secret-token")
    assert ok1 is False
    assert findings1[0].get("nixpkgs_pr") == expected_links
    assert adapter.calls == 1
    cache_db = tmp_path / "sbomnix" / "http_cache.sqlite"
    assert not cache_db.exists() or b"secret-repo" not in cache_db.read_bytes()

    findings2 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok2 = nixprs.enrich_actionable(findings2, token="secret-token")
    assert ok2 is True
    assert findings2[0]["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/999"
    assert adapter.calls == 2

    findings3 = [{"vuln_id": "CVE-2026-0001", "package": "pkg", "whitelist": False}]
    ok3 = nixprs.enrich_actionable(findings3, token="secret-token")
    assert ok3 is True
    assert findings3[0]["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/999"
    assert adapter.calls == 2


@pytest.mark.parametrize(
    ("payload", "status_code", "expected"),
    [
        pytest.param(
            {"items": [], "incomplete_results": False}, 200, True, id="empty-complete"
        ),
        pytest.param(
            {"items": [_pr_item(42)], "incomplete_results": False},
            200,
            True,
            id="valid-with-repository-url",
        ),
        pytest.param({"items": []}, 200, False, id="missing-incomplete-results"),
        pytest.param(
            {"items": [], "incomplete_results": 0}, 200, False, id="int-incomplete"
        ),
        pytest.param(
            {"items": [], "incomplete_results": "false"},
            200,
            False,
            id="str-incomplete",
        ),
        pytest.param(
            {"items": [], "incomplete_results": None},
            200,
            False,
            id="none-incomplete",
        ),
        pytest.param([], 200, False, id="non-dict-json"),
        pytest.param(
            {"items": {}, "incomplete_results": False}, 200, False, id="non-list-items"
        ),
        pytest.param(
            {"items": [None], "incomplete_results": False}, 200, False, id="null-item"
        ),
        pytest.param(
            {"items": [{}], "incomplete_results": False}, 200, False, id="empty-item"
        ),
        pytest.param(
            {"items": [{"html_url": 123}], "incomplete_results": False},
            200,
            False,
            id="non-string-url",
        ),
        pytest.param(
            {
                "items": [{"html_url": "https://github.com/NixOS/nixpkgs/issues/123"}],
                "incomplete_results": False,
            },
            200,
            False,
            id="non-pr-issue-url",
        ),
        pytest.param(
            {
                "items": [
                    {"html_url": ("https://github.com/NixOS/nixpkgs-private/pull/1")}
                ],
                "incomplete_results": False,
            },
            200,
            False,
            id="prefix-spoofed-repo",
        ),
        pytest.param(
            {
                "items": [{"html_url": "https://github.com/NixOS/nixpkgs/pull/1?x=1"}],
                "incomplete_results": False,
            },
            200,
            False,
            id="query-string-url",
        ),
        pytest.param(
            {
                "items": [{"html_url": "https://github.com/NixOS/nixpkgs/pull/1\n"}],
                "incomplete_results": False,
            },
            200,
            False,
            id="trailing-newline-url",
        ),
        pytest.param(
            {
                "items": [
                    {
                        "html_url": "https://github.com/NixOS/nixpkgs/pull/1",
                        "repository_url": "https://api.github.com/repos/other/repo",
                    }
                ],
                "incomplete_results": False,
            },
            200,
            False,
            id="mismatched-repository-url",
        ),
        pytest.param(
            {"items": [], "incomplete_results": False}, 500, False, id="non-200"
        ),
    ],
)
def test_cache_complete_search_response_edge_cases(payload, status_code, expected):
    resp = _json_response(payload, status_code=status_code)
    assert nixprs._cache_complete_search_response(resp) is expected


def test_parse_search_response_keeps_valid_sibling_when_item_malformed():
    resp = _json_response(
        {
            "items": [
                _pr_item(123),
                {"html_url": 123},
                None,
                {},
            ],
            "incomplete_results": False,
        }
    )
    parsed = nixprs._parse_search_response(resp)
    assert parsed == ["https://github.com/NixOS/nixpkgs/pull/123"]
    assert parsed.complete is False


def test_enrich_partial_retry_upgrades_or_keeps_valid_links():
    upgrade_calls = []

    def upgrade_fetcher(query, token, sleeper):
        upgrade_calls.append(query)
        if len(upgrade_calls) == 1:
            return nixprs._PrSearchUrls(
                ["https://github.com/NixOS/nixpkgs/pull/1"], complete=False
            )
        return nixprs._PrSearchUrls(
            [
                "https://github.com/NixOS/nixpkgs/pull/1",
                "https://github.com/NixOS/nixpkgs/pull/2",
            ],
            complete=True,
        )

    upgrade_findings = [
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "b", "whitelist": False},
    ]
    assert (
        nixprs.enrich_actionable(upgrade_findings, token="t", fetcher=upgrade_fetcher)
        is True
    )
    expected_upgraded = (
        "https://github.com/NixOS/nixpkgs/pull/1 "
        "https://github.com/NixOS/nixpkgs/pull/2"
    )
    assert upgrade_findings[0]["nixpkgs_pr"] == expected_upgraded
    assert upgrade_findings[1]["nixpkgs_pr"] == expected_upgraded

    partial_calls = []

    def partial_then_error(query, token, sleeper):
        partial_calls.append(query)
        if len(partial_calls) == 1:
            return nixprs._PrSearchUrls(
                ["https://github.com/NixOS/nixpkgs/pull/1"], complete=False
            )
        raise RuntimeError("boom")

    partial_findings = [
        {"vuln_id": "CVE-1", "package": "a", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "b", "whitelist": False},
        {"vuln_id": "CVE-1", "package": "c", "whitelist": False},
    ]
    assert (
        nixprs.enrich_actionable(
            partial_findings, token="t", fetcher=partial_then_error
        )
        is False
    )
    assert len(partial_calls) == nixprs.MAX_LOOKUP_ATTEMPTS
    for finding in partial_findings:
        assert finding["nixpkgs_pr"] == "https://github.com/NixOS/nixpkgs/pull/1"


def test_strip_vary_headers_edge_cases():
    sole = requests.Response()
    sole.headers["Vary"] = "Authorization"
    http_cache._strip_vary_headers(sole, ("authorization",))
    assert "Vary" not in sole.headers

    wildcard = requests.Response()
    wildcard.headers["Vary"] = "*"
    http_cache._strip_vary_headers(wildcard, ("Authorization",))
    assert wildcard.headers["Vary"] == "*"

    mixed = requests.Response()
    mixed.headers["Vary"] = "Accept, Authorization, Cookie"
    http_cache._strip_vary_headers(mixed, ("AUTHORIZATION",))
    assert mixed.headers["Vary"] == "Accept, Cookie"
