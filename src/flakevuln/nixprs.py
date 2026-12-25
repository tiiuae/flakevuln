#!/usr/bin/env python3
"""Best-effort nixpkgs PR enrichment for the trusted `report` phase.

This runs once on the final actionable set, never per scan and never in the
untrusted scan phase, so it is the only place a GitHub token is used. It is
deliberately best-effort: any failure (rate limit, network, auth) is
non-fatal and simply leaves the PR links empty.

We intentionally do not delegate this to `vulnxscan --nixprs`: flakevuln wants
PR lookup to happen only after findings are materialized, once on the current
actionable set, in the trusted report phase rather than inside the untrusted
scan/eval path.
"""

import logging
import os
import re
import time
import urllib.parse

from flakevuln.http_cache import create_cached_limited_session

LOG = logging.getLogger(os.path.abspath(__file__))

GITHUB_SEARCH_URL = "https://api.github.com/search/issues"
GITHUB_API_CACHE_SECONDS = 6 * 60 * 60
REQUEST_TIMEOUT = 60
MAX_RESULTS = 5
USER_AGENT = "flakevuln-nixprs/0 (https://github.com/tiiuae/flakevuln)"
ANON_SEARCH_REQUESTS_PER_MINUTE = 9
AUTH_SEARCH_REQUESTS_PER_MINUTE = 29
SEARCH_REQUESTS_PER_SECOND = 1
DEFAULT_RATE_LIMIT_RETRY_DELAY = 60
MAX_RATE_LIMIT_RETRY_DELAY = 120
# Per vuln_id lookup attempts before the id is given up on for this run.
MAX_LOOKUP_ATTEMPTS = 2
# Findings are untrusted input and GitHub search has its own query syntax, so
# only search for short, plain identifiers such as CVE-2026-0001 or OSV-2026-1.
SEARCHABLE_VULN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
NIXPKGS_PR_URL_RE = re.compile(
    r"^https://github\.com/(?i:NixOS/nixpkgs)/pull/[1-9][0-9]*\Z"
)
NIXPKGS_REPOSITORY_URL_RE = re.compile(
    r"^https://api\.github\.com/repos/(?i:NixOS/nixpkgs)\Z"
)


class _PrSearchUrls(list):
    """Validated PR URLs carrying whether the search response was complete."""

    def __init__(self, urls=(), *, complete=True):
        super().__init__(urls)
        self.complete = complete


def _validated_nixpkgs_pr_url(item):
    """Return a validated NixOS/nixpkgs PR URL from a search item, or None."""
    if not isinstance(item, dict):
        return None
    html_url = item.get("html_url")
    if not isinstance(html_url, str) or not NIXPKGS_PR_URL_RE.fullmatch(html_url):
        return None
    if "repository_url" in item:
        repo_url = item["repository_url"]
        if not isinstance(repo_url, str) or not NIXPKGS_REPOSITORY_URL_RE.fullmatch(
            repo_url
        ):
            return None
    return html_url


def _parse_search_response(resp):
    """Return validated NixOS/nixpkgs PR URLs with a completeness flag."""
    payload = resp.json()
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise ValueError("malformed GitHub search response")
    complete = payload.get("incomplete_results") is False
    urls = []
    for item in items:
        url = _validated_nixpkgs_pr_url(item)
        if url is None:
            complete = False
            continue
        if len(urls) < MAX_RESULTS and url not in urls:
            urls.append(url)
    return _PrSearchUrls(urls, complete=complete)


def _cache_complete_search_response(response) -> bool:
    """Keep incomplete, malformed, or non-nixpkgs responses out of the cache."""
    if getattr(response, "status_code", None) != 200:
        return False
    try:
        return _parse_search_response(response).complete
    except (ValueError, TypeError):
        return False


def _rate_limit_retry_delay(resp, *, fallback_delay, now=None):
    """Return the best retry delay hinted by GitHub rate-limit headers."""
    headers = getattr(resp, "headers", {}) or {}
    retry_after = str(headers.get("retry-after", "")).strip()
    if retry_after:
        try:
            delay = max(0, int(float(retry_after)))
            return min(delay, MAX_RATE_LIMIT_RETRY_DELAY)
        except ValueError:
            pass

    remaining = str(headers.get("x-ratelimit-remaining", "")).strip()
    reset = str(headers.get("x-ratelimit-reset", "")).strip()
    if remaining == "0" and reset:
        try:
            reset_at = int(reset)
        except ValueError:
            pass
        else:
            now_epoch = int(time.time() if now is None else now())
            delay = max(0, reset_at - now_epoch)
            return min(delay, MAX_RATE_LIMIT_RETRY_DELAY)

    return min(fallback_delay, MAX_RATE_LIMIT_RETRY_DELAY)


def _create_github_session(token):
    """Create the shared cached session used for GitHub PR lookups."""
    per_minute = (
        AUTH_SEARCH_REQUESTS_PER_MINUTE if token else ANON_SEARCH_REQUESTS_PER_MINUTE
    )
    # GitHub's /search/issues responses include "Vary: ..., Authorization, ...".
    # Because requests-cache keeps "Authorization" in DEFAULT_IGNORED_PARAMS
    # (and redacts it before writing to http_cache.sqlite), _validate_vary()
    # otherwise forces a cache miss on every authenticated request. --nixprs
    # only queries public repo:NixOS/nixpkgs PRs (the token only raises the
    # rate limit), so stripping Authorization from Vary restores caching while
    # keeping tokens redacted on disk. filter_fn restricts caching to complete,
    # valid NixOS/nixpkgs responses.
    session = create_cached_limited_session(
        per_minute=per_minute,
        per_second=SEARCH_REQUESTS_PER_SECOND,
        expire_after=GITHUB_API_CACHE_SECONDS,
        user_agent=USER_AGENT,
        filter_fn=_cache_complete_search_response,
        strip_vary_headers=("Authorization",),
    )
    session.headers.update({"Accept": "application/vnd.github+json"})
    if token:
        session.headers.update({"Authorization": f"Bearer {token}"})
    return session


def _default_fetcher(
    query_str, token, sleeper, *, session=None, timeout=REQUEST_TIMEOUT
):
    """Query the GitHub issues search API; return up to MAX_RESULTS PR URLs.

    Retries a couple of times on rate limiting, then raises. Other HTTP and
    network errors raise immediately. Either way the caller treats the raise
    as a non-fatal enrichment failure.
    """
    quoted = urllib.parse.quote(query_str, safe="")
    url = f"{GITHUB_SEARCH_URL}?q={quoted}&per_page={MAX_RESULTS}"
    owns_session = session is None
    if owns_session:
        session = _create_github_session(token)
    delay = DEFAULT_RATE_LIMIT_RETRY_DELAY
    try:
        for attempt in range(3):
            resp = session.get(url, timeout=timeout)
            text = str(getattr(resp, "text", "") or "")
            is_rate_limit = resp.status_code in (403, 429) and (
                "rate limit" in text.lower()
            )
            if is_rate_limit and attempt < 2:
                retry_delay = _rate_limit_retry_delay(resp, fallback_delay=delay)
                LOG.debug("Rate limited; sleeping %ss before retry", retry_delay)
                sleeper(retry_delay)
                delay *= 2
                continue
            resp.raise_for_status()
            return _parse_search_response(resp)
        # Not reachable: the last attempt either returns or raises above.
        return []
    finally:
        if owns_session and hasattr(session, "close"):
            session.close()


def is_searchable_vuln_id(value):
    """Return True when `value` is a short, plain identifier safe to search for."""
    return bool(SEARCHABLE_VULN_ID_RE.fullmatch(str(value)))


def _eligible_findings(actionable, excluded_packages):
    """Yield the (finding, vuln_id) pairs that qualify for a PR lookup."""
    for finding in actionable:
        if finding.get("whitelist"):
            continue
        package = str(finding.get("package", "")).strip()
        vuln_id = finding.get("vuln_id", "")
        if not vuln_id or package in excluded_packages:
            continue
        yield finding, vuln_id


def _call_fetcher(fetcher, query, token, sleeper, session):
    """Invoke `fetcher`, passing `session` only when using the default fetcher."""
    if session is None:
        return fetcher(query, token, sleeper)
    return fetcher(query, token, sleeper, session=session)


def _merge_partial_urls(existing, incoming):
    """Merge unique PR URLs preserving order up to MAX_RESULTS."""
    merged = list(existing)
    for url in incoming:
        if len(merged) >= MAX_RESULTS:
            break
        if url not in merged:
            merged.append(url)
    return merged


class _LookupState:
    """Per-run cache and retry state for nixpkgs PR lookups."""

    def __init__(self, *, fetcher, token, sleeper, session):
        self.fetcher = fetcher
        self.token = token
        self.sleeper = sleeper
        self.session = session
        self.complete_urls = {}
        self.partial_urls = {}
        self.failures = {}
        self.queried = []

    def lookup(self, finding, vuln_id):
        """Resolve one eligible finding, retrying failures and partial responses."""
        self.queried.append((finding, vuln_id))
        if (
            vuln_id in self.complete_urls
            or self.failures.get(vuln_id, 0) >= MAX_LOOKUP_ATTEMPTS
        ):
            return
        if not is_searchable_vuln_id(vuln_id):
            LOG.warning(
                "Skipping nixpkgs PR lookup for unexpected vulnerability id %.100r",
                vuln_id,
            )
            self.failures[vuln_id] = MAX_LOOKUP_ATTEMPTS
            return
        query = f"repo:NixOS/nixpkgs is:pr {vuln_id}"
        try:
            urls = _call_fetcher(
                self.fetcher, query, self.token, self.sleeper, self.session
            )
        except Exception as error:
            LOG.warning("nixpkgs PR enrichment failed for %s: %s", vuln_id, error)
            self.failures[vuln_id] = self.failures.get(vuln_id, 0) + 1
            return
        if not getattr(urls, "complete", True):
            LOG.warning(
                "nixpkgs PR enrichment returned incomplete or invalid results for %s",
                vuln_id,
            )
            self.failures[vuln_id] = self.failures.get(vuln_id, 0) + 1
            merged = _merge_partial_urls(self.partial_urls.get(vuln_id, ()), urls)
            if merged:
                self.partial_urls[vuln_id] = merged
            return
        self.complete_urls[vuln_id] = " ".join(urls)

    def apply(self):
        """Write resolved links onto findings and report whether all are complete."""
        for finding, vuln_id in self.queried:
            if vuln_id in self.complete_urls:
                finding["nixpkgs_pr"] = self.complete_urls[vuln_id]
            elif vuln_id in self.partial_urls:
                finding["nixpkgs_pr"] = " ".join(self.partial_urls[vuln_id])
        return all(vuln_id in self.complete_urls for _finding, vuln_id in self.queried)


def enrich_actionable(
    actionable, token="", *, exclude_packages=(), sleeper=None, fetcher=None
):
    """Annotate each non-whitelisted finding with a `nixpkgs_pr` field.

    Returns True if every eligible finding got a complete lookup result, False
    if any failed or returned incomplete or invalid data after retries and
    backfill. Valid NixOS/nixpkgs PR links from incomplete or invalid responses
    are still preserved on findings. Only complete lookups are cached per
    vuln_id: a failed or incomplete id is retried once by the next finding that
    shares it, then given up on so duplicates do not each pay for the same
    failure. An id that `is_searchable_vuln_id` rejects is never searched for and
    counts as a missing result. `fetcher` is injectable for testing; by default
    it queries the live GitHub search API.
    """
    excluded_packages = {
        str(package).strip()
        for package in (exclude_packages or ())
        if str(package).strip()
    }
    sleeper = time.sleep if sleeper is None else sleeper
    use_default_fetcher = fetcher is None
    fetcher = _default_fetcher if fetcher is None else fetcher
    if not token:
        LOG.warning("No GH_TOKEN for --nixprs; using anonymous (low) rate limit")
    session = _create_github_session(token) if use_default_fetcher else None
    state = _LookupState(fetcher=fetcher, token=token, sleeper=sleeper, session=session)
    try:
        for finding, vuln_id in _eligible_findings(actionable, excluded_packages):
            state.lookup(finding, vuln_id)
        return state.apply()
    finally:
        if session is not None:
            session.close()
