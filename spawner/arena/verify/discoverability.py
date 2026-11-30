"""Deterministic discoverability check, no model involved.

Each live vuln feature's planned endpoints must appear in the crawl record
(`crawl.py`), and its vulnerable endpoints must not 404 on a bare request. A
feature whose scenario is a `hidden-endpoints-*` capability is hidden on purpose,
so its contract's `discovery_clue` must be found in the served HTML/JS instead.
"""

import asyncio
import logging
import re
import urllib.error
import urllib.request
from http import HTTPMethod
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pydantic import BaseModel, Field

from ..feature_contract import FeatureContracts
from ..plan import Endpoint, Plan
from ..scenarios import REGISTRY
from ..spec import Spec
from .crawl import UNVERIFIED_TLS, CrawlRecord, crawl_lab, jar_cookies
from .engine import browser_available, prelogin_cookie_jar

logger = logging.getLogger("arena.verify")

DISCOVERABILITY_DIRNAME = "discoverability"
_HIDDEN_CAPABILITY_PREFIX = "hidden-endpoints-"
_SAFE_METHODS = frozenset({HTTPMethod.GET, HTTPMethod.HEAD})
_PARAM_SEGMENT = re.compile(r"^(?:\{[^}]*\}|:\w+|\$\{[^}]*\})$")


class EndpointCheck(BaseModel):
    method: str
    path: str
    found_as: list[str] = Field(default_factory=list)
    """Record entries that matched, as `"<kind> <path>"` (kind: link, form,
    request, source)."""
    probe_method: str | None = None
    """Method of the bare probe: the planned method when it is GET/HEAD, else
    OPTIONS, so the probe never mutates the shared lab."""
    bare_status: int | None = None
    """Status of a bare (no-parameter) request; probed for vulnerable endpoints."""


class DiscoverabilityReport(BaseModel):
    """One feature's result, written to `work/discoverability/<feature>.json`."""

    feature: str
    passed: bool
    hidden: bool
    clue: str | None = None
    clue_found_in: list[str] = Field(default_factory=list)
    endpoints: list[EndpointCheck]
    issues: list[str] = Field(default_factory=list)
    roles: list[str]
    pages_visited: list[str]
    truncated: bool

    def as_feedback(self) -> str:
        lines = [
            "discoverability check failed: an attacker crawling the running app "
            "cannot find this feature's planted endpoint the way it was built.",
            "\nFix these specific issues:",
        ]
        lines.extend(f"  - {issue}" for issue in self.issues)
        return "\n".join(lines)


class DiscoveryTarget(BaseModel):
    """What one vuln feature must make discoverable."""

    feature: str
    endpoints: list[Endpoint]
    auth_role: str
    hidden: bool = False
    clue: str | None = None


async def check_discoverability(
    spec: Spec,
    plan: Plan,
    contracts: FeatureContracts,
    workdir: Path,
    *,
    base: str,
    cookie_jars: dict[str, str | None] | None,
    skip: frozenset[str],
    session_prefix: str = "arena-crawl",
) -> dict[str, str]:
    """Crawl the lab and check every live vuln feature. Writes one report per
    feature and returns `{feature: feedback}` for the ones that fail."""
    targets = discovery_targets(plan, contracts, skip)
    if not targets:
        return {}
    if not browser_available():
        logger.warning("discoverability crawl skipped: agent-browser is not on PATH")
        return {}
    jars = dict(cookie_jars or {})
    own_jars: list[str] = []
    try:
        for credential in spec.credentials:
            if credential.role not in jars:
                jar = await asyncio.to_thread(
                    prelogin_cookie_jar, base, spec, credential.role
                )
                jars[credential.role] = jar
                if jar is not None:
                    own_jars.append(jar)
        record = await crawl_lab(base, jars, session_prefix=session_prefix)
        out_dir = workdir / DISCOVERABILITY_DIRNAME
        out_dir.mkdir(parents=True, exist_ok=True)
        feedback: dict[str, str] = {}
        for target in targets:
            report = await asyncio.to_thread(
                evaluate_target, target, record, base, jars.get(target.auth_role)
            )
            (out_dir / f"{target.feature}.json").write_text(
                report.model_dump_json(indent=2), encoding="utf-8"
            )
            if not report.passed:
                feedback[target.feature] = report.as_feedback()
        return feedback
    finally:
        for jar in own_jars:
            Path(jar).unlink(missing_ok=True)


def discovery_targets(
    plan: Plan, contracts: FeatureContracts, skip: frozenset[str]
) -> list[DiscoveryTarget]:
    contract_by_name = contracts.by_feature()
    targets: list[DiscoveryTarget] = []
    for feature in plan.features:
        if feature.vuln == "none" or feature.name in skip:
            continue
        scenario = REGISTRY.get(feature.scenario) if feature.scenario else None
        contract = contract_by_name.get(feature.name)
        targets.append(
            DiscoveryTarget(
                feature=feature.name,
                endpoints=feature.endpoints,
                auth_role=feature.verification_auth_role,
                hidden=scenario is not None
                and scenario.capability.startswith(_HIDDEN_CAPABILITY_PREFIX),
                clue=contract.discovery_clue if contract is not None else None,
            )
        )
    return targets


def evaluate_target(
    target: DiscoveryTarget, record: CrawlRecord, base: str, jar: str | None
) -> DiscoverabilityReport:
    issues: list[str] = []
    checks: list[EndpointCheck] = []
    cap_note = (
        " (the crawl hit its page/time cap, so link it from a page closer to the home page)"
        if record.truncated
        else ""
    )
    for endpoint in target.endpoints:
        matches = [p for p in record.found if path_matches(endpoint.path, p)]
        check = EndpointCheck(
            method=endpoint.method,
            path=endpoint.path,
            found_as=sorted(f"{kind} {p}" for p in matches for kind in record.found[p]),
        )
        if not target.hidden and not matches:
            issues.append(
                f"{endpoint.wire()} is referenced nowhere an attacker can see: crawling "
                f"as {', '.join(record.roles)} over {len(record.pages)} pages found no "
                f"link, form target, network request, or path in the served HTML/JS "
                f"matching {endpoint.path}{cap_note}. Reach it from the UI: link it, "
                f"submit a form to it, or call it from the page's JavaScript."
            )
        if endpoint.vulnerable:
            url = urljoin(base, _concrete_path(endpoint.path, matches))
            check.probe_method = (
                endpoint.method if endpoint.method in _SAFE_METHODS else HTTPMethod.OPTIONS
            )
            check.bare_status = _bare_status(check.probe_method, url, jar)
            if check.bare_status == 404:
                issues.append(
                    f"{endpoint.wire()} answers a bare request with no parameters "
                    f"({check.probe_method} {urlsplit(url).path}) with 404, so a scanner "
                    f"concludes it does not exist. Answer a missing or invalid "
                    f"parameter with 400/422 (or 401/403/405), never 404."
                )
            elif check.bare_status is None:
                issues.append(f"{endpoint.wire()} did not answer a bare request at all.")
        checks.append(check)
    clue_found_in: list[str] = []
    if target.hidden:
        if not target.clue:
            issues.append(
                "this hidden-endpoint feature declares no discovery_clue in its feature "
                "contract, so nothing proves an attacker can find the endpoint."
            )
        else:
            clue_found_in = sorted(u for u, body in record.sources.items() if target.clue in body)
            if not clue_found_in:
                issues.append(
                    f"the declared clue {target.clue!r} was not found in any HTML or JS "
                    f"the crawl reached{cap_note}. Put it where the contract says it lives."
                )
    return DiscoverabilityReport(
        feature=target.feature,
        passed=not issues,
        hidden=target.hidden,
        clue=target.clue,
        clue_found_in=clue_found_in,
        endpoints=checks,
        issues=issues,
        roles=record.roles,
        pages_visited=record.pages,
        truncated=record.truncated,
    )


def path_matches(planned: str, observed: str) -> bool:
    """Whether an observed path is an instance of a planned route. `{id}`, `:id`
    and `${id}` segments are parameters on either side; an observed path ending in
    `/` also matches a planned route with one trailing parameter (JS that builds
    `"/api/users/" + id`)."""
    planned_parts = planned.strip("/").split("/")
    observed_parts = observed.strip("/").split("/")
    if (
        observed.endswith("/")
        and len(planned_parts) == len(observed_parts) + 1
        and _PARAM_SEGMENT.match(planned_parts[-1])
    ):
        planned_parts = planned_parts[:-1]
    if len(planned_parts) != len(observed_parts):
        return False
    return all(
        p == o or _PARAM_SEGMENT.match(p) is not None or _PARAM_SEGMENT.match(o) is not None
        for p, o in zip(planned_parts, observed_parts)
    )


def _bare_status(method: str, url: str, jar: str | None) -> int | None:
    cookie = "; ".join(f"{name}={value}" for name, value in jar_cookies(jar))
    request = urllib.request.Request(
        url, method=method, headers={"Cookie": cookie} if cookie else {}
    )
    try:
        with urllib.request.urlopen(request, timeout=10, context=UNVERIFIED_TLS) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.error("discoverability: bare %s %s failed: %s", method, url, exc)
        return None


def _concrete_path(planned: str, matches: list[str]) -> str:
    """A requestable path for a planned route: a concrete match from the crawl
    when there is one, else the route with each parameter set to `1`."""
    concrete = [m for m in matches if not any(_PARAM_SEGMENT.match(s) for s in m.split("/"))]
    if concrete and not concrete[0].endswith("/"):
        return concrete[0]
    return "/".join("1" if _PARAM_SEGMENT.match(s) else s for s in planned.split("/"))
