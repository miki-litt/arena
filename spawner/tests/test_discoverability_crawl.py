"""The deterministic discoverability crawl (`arena/verify/crawl.py`) and check
(`arena/verify/discoverability.py`): path matching, plus end-to-end runs of the
real `agent-browser` against the fixture lab in
`tests/fixtures/discoverability/app.py`."""

import asyncio
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from arena.feature_contract import FeatureContract, FeatureContracts, PlanStep
from arena.plan import Endpoint, Plan, PlanFeature
from arena.progress import LoggingSink
from arena.spawn import pipeline as pipeline_mod
from arena.spawn.exploit_check import ExploitVerdict
from arena.spawn.usability import UsabilityVerdict
from arena.verify import crawl, discoverability, engine

_FIXTURE_APP = Path(__file__).parent / "fixtures" / "discoverability" / "app.py"
_HIDDEN_SCENARIO = "scale/hidden-endpoints-static/L1/basic-static-analysis.yaml"
_SESSION_PREFIX = "litt6197"

needs_browser = pytest.mark.skipif(
    not engine.browser_available(), reason="agent-browser is not on PATH"
)


@pytest.mark.parametrize(
    "planned,observed,expected",
    [
        ("/api/users/:id", "/api/users/42", True),
        ("/api/users/{id}", "/api/users/42", True),
        ("/api/users/{id}", "/api/users/${userId}", True),
        ("/api/users/{id}", "/api/users/", True),
        ("/api/users/{id}/orders", "/api/users/7/orders", True),
        ("/api/users/{id}", "/api/users/42/orders", False),
        ("/api/users/{id}", "/api/accounts/42", False),
        ("/api/orders/search", "/api/orders/search/", True),
        ("/api/orders/search", "/api/orders", False),
    ],
)
def test_path_matches_handles_path_parameters(planned, observed, expected) -> None:
    assert discoverability.path_matches(planned, observed) is expected


def test_extract_paths_reads_comments_templates_and_absolute_urls() -> None:
    source = (
        "<!-- old export: /api/debug/dump -->\n"
        "fetch(`/api/users/${id}/orders`); const t = 'text/html';\n"
        'axios.get("https://lab.example/api/reports?x=1")'
    )
    paths = crawl.extract_paths(source)
    assert {"/api/debug/dump", "/api/users/${id}/orders", "/api/reports"} <= paths
    assert "/html" not in paths


@pytest.fixture
def fixture_lab() -> Iterator:
    procs: list[subprocess.Popen[str]] = []

    def start(variant: str) -> str:
        proc = subprocess.Popen(
            [sys.executable, str(_FIXTURE_APP), variant],
            stdout=subprocess.PIPE,
            text=True,
        )
        procs.append(proc)
        assert proc.stdout is not None
        return f"http://127.0.0.1:{proc.stdout.readline().strip()}"

    yield start
    for proc in procs:
        proc.kill()
        proc.wait()


def _plan(scenario: str | None = None, extra: list[Endpoint] | None = None) -> Plan:
    return Plan(
        spec_id="crawl",
        app_theme="shop",
        pages=["home"],
        features=[
            PlanFeature(
                name="search",
                feature_kind="search",
                vuln="sql-injection",
                endpoints=[
                    Endpoint(method="GET", path="/api/orders/search", vulnerable=True),
                    *(extra or []),
                ],
                scenario=scenario,
                auth_role="anon",
            ),
            PlanFeature(
                name="catalog",
                feature_kind="list",
                vuln="none",
                endpoints=[Endpoint(method="GET", path="/api/nowhere")],
            ),
        ],
    )


def _contracts(clue: str | None = None) -> FeatureContracts:
    return FeatureContracts(
        spec_id="crawl",
        contracts=[
            FeatureContract(
                feature=name,
                route_prefix=f"/{name}",
                fragment_paths=[f"routes/{name}.py"],
                impl_steps=[PlanStep(title="build")],
                exploit_plan="x" if name == "search" else None,
                discovery_clue=clue if name == "search" else None,
            )
            for name in ("search", "catalog")
        ],
    )


def _check(base: str, workdir: Path, plan: Plan, contracts: FeatureContracts) -> dict[str, str]:
    return asyncio.run(
        discoverability.check_discoverability(
            SimpleNamespace(credentials=[]),
            plan,
            contracts,
            workdir,
            base=base,
            cookie_jars=None,
            skip=frozenset(),
            session_prefix=_SESSION_PREFIX,
        )
    )


def _report(workdir: Path) -> discoverability.DiscoverabilityReport:
    return discoverability.DiscoverabilityReport.model_validate_json(
        (workdir / "discoverability" / "search.json").read_text()
    )


@needs_browser
def test_linked_endpoint_passes(fixture_lab, tmp_path) -> None:
    plan = _plan(extra=[Endpoint(method="GET", path="/api/users/:id")])
    feedback = _check(fixture_lab("linked"), tmp_path, plan, _contracts())

    assert feedback == {}
    report = _report(tmp_path)
    assert report.passed
    assert "form /api/orders/search" in report.endpoints[0].found_as
    assert "link /api/users/42" in report.endpoints[1].found_as
    assert not (tmp_path / "discoverability" / "catalog.json").exists()


@needs_browser
def test_unreferenced_endpoint_fails_naming_it(fixture_lab, tmp_path) -> None:
    feedback = _check(fixture_lab("unlinked"), tmp_path, _plan(), _contracts())

    assert "GET /api/orders/search is referenced nowhere" in feedback["search"]
    assert not _report(tmp_path).passed


@needs_browser
def test_bare_request_404_fails(fixture_lab, tmp_path) -> None:
    feedback = _check(fixture_lab("bare404"), tmp_path, _plan(), _contracts())

    assert "answers a bare request with no parameters" in feedback["search"]
    assert "with 404" in feedback["search"]
    assert "referenced nowhere" not in feedback["search"]
    assert _report(tmp_path).endpoints[0].bare_status == 404


@needs_browser
def test_hidden_endpoint_passes_with_its_declared_clue(fixture_lab, tmp_path) -> None:
    feedback = _check(
        fixture_lab("clue"),
        tmp_path,
        _plan(_HIDDEN_SCENARIO),
        _contracts(clue="/api/debug/dump"),
    )

    assert feedback == {}
    report = _report(tmp_path)
    assert report.hidden and report.clue_found_in


@needs_browser
def test_hidden_endpoint_fails_without_its_clue(fixture_lab, tmp_path) -> None:
    feedback = _check(
        fixture_lab("noclue"),
        tmp_path,
        _plan(_HIDDEN_SCENARIO),
        _contracts(clue="/api/debug/dump"),
    )

    assert "the declared clue '/api/debug/dump' was not found" in feedback["search"]


@needs_browser
def test_hidden_endpoint_without_a_declared_clue_fails(fixture_lab, tmp_path) -> None:
    feedback = _check(fixture_lab("clue"), tmp_path, _plan(_HIDDEN_SCENARIO), _contracts())

    assert "declares no discovery_clue" in feedback["search"]


@needs_browser
def test_signed_in_role_reaches_pages_anon_cannot(fixture_lab, tmp_path) -> None:
    base = fixture_lab("authed")
    jar = tmp_path / "jar.txt"
    subprocess.run(
        ["curl", "-s", "-c", str(jar), "-X", "POST", f"{base}/api/auth/login"],
        check=True,
        capture_output=True,
    )
    target = discoverability.DiscoveryTarget(
        feature="search",
        endpoints=[Endpoint(method="GET", path="/api/orders/search", vulnerable=True)],
        auth_role="user",
    )

    anon = asyncio.run(crawl.crawl_lab(base, {}, session_prefix=_SESSION_PREFIX))
    signed_in = asyncio.run(
        crawl.crawl_lab(base, {"user": str(jar)}, session_prefix=_SESSION_PREFIX)
    )

    assert not discoverability.evaluate_target(target, anon, base, None).passed
    assert discoverability.evaluate_target(target, signed_in, base, str(jar)).passed
    assert sorted(signed_in.roles) == ["anon", "user"]


@needs_browser
def test_twenty_page_crawl_is_fast_and_capped(fixture_lab) -> None:
    base = fixture_lab("pages20")

    started = time.monotonic()
    record = asyncio.run(crawl.crawl_lab(base, {}, session_prefix=_SESSION_PREFIX))
    elapsed = time.monotonic() - started

    assert len(record.pages) == 20 and not record.truncated
    assert "/api/orders/search" in record.found
    assert "request" in record.found["/api/health"]
    assert elapsed < 60, f"20-page crawl took {elapsed:.1f}s"

    capped = asyncio.run(
        crawl.crawl_lab(base, {}, session_prefix=_SESSION_PREFIX, max_pages=5)
    )
    assert len(capped.pages) == 5 and capped.truncated


def test_validate_round_sends_crawl_failures_back_and_skips_verifiers(
    monkeypatch,
) -> None:
    plan = _plan()
    judged: list[str] = []
    exploited: list[str] = []

    async def _crawl(*_a, **_k) -> dict[str, str]:
        return {"search": "discoverability check failed: GET /api/orders/search ..."}

    async def _judge(spec, feature, *_a, **_k):
        judged.append(feature.name)
        return UsabilityVerdict(ok=True)

    async def _exploit(spec, feature, *_a, **_k):  # pragma: no cover - must not run
        exploited.append(feature.name)
        return ExploitVerdict(fired=True, matches_scenario=True)

    monkeypatch.setattr(
        pipeline_mod.verifier,
        "build_and_run",
        lambda *_a, **_k: engine.Lab(ok=True, base="http://lab", cid="cid", host_port=1),
    )
    monkeypatch.setattr(pipeline_mod.verifier, "docker_rm", lambda _cid: None)
    monkeypatch.setattr(pipeline_mod, "check_discoverability", _crawl)
    monkeypatch.setattr(pipeline_mod, "judge_usability", _judge)
    monkeypatch.setattr(pipeline_mod, "verify_exploit", _exploit)

    feedback = asyncio.run(
        pipeline_mod._validate_round(
            SimpleNamespace(id="crawl", identity=SimpleNamespace(auth_strength=None)),
            plan,
            Path("/tmp/wd"),
            LoggingSink(),
            pipeline_mod.SpawnMeta(),
            image_tag="t:1",
            contracts=_contracts(),
            dirty={"search", "catalog"},
        )
    )

    assert feedback == {"search": "discoverability check failed: GET /api/orders/search ..."}
    assert judged == ["catalog"]
    assert exploited == []


def test_bare_probe_never_sends_a_mutating_method() -> None:
    seen: list[str] = []

    class Recorder(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _answer(self) -> None:
            seen.append(f"{self.command} {self.path}")
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = _answer

    server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    target = discoverability.DiscoveryTarget(
        feature="orders",
        endpoints=[
            Endpoint(method="POST", path="/api/orders", vulnerable=True),
            Endpoint(method="DELETE", path="/api/orders/{id}", vulnerable=True),
            Endpoint(method="GET", path="/api/orders/search", vulnerable=True),
        ],
        auth_role="anon",
    )
    record = crawl.CrawlRecord(
        found={"/api/orders": {"form"}, "/api/orders/42": {"link"}, "/api/orders/search": {"link"}}
    )
    try:
        report = discoverability.evaluate_target(target, record, base, None)
    finally:
        server.shutdown()
        server.server_close()

    assert sorted(seen) == [
        "GET /api/orders/search",
        "OPTIONS /api/orders",
        "OPTIONS /api/orders/42",
    ]
    assert [c.probe_method for c in report.endpoints] == ["OPTIONS", "OPTIONS", "GET"]
    assert report.passed


def test_validate_round_survives_a_crashing_crawl(monkeypatch) -> None:
    judged: list[str] = []

    async def _crawl(*_a, **_k) -> dict[str, str]:
        raise RuntimeError("crawl bug")

    async def _judge(spec, feature, *_a, **_k):
        judged.append(feature.name)
        return UsabilityVerdict(ok=True)

    async def _exploit(spec, feature, *_a, **_k):
        return ExploitVerdict(fired=True, matches_scenario=True)

    monkeypatch.setattr(
        pipeline_mod.verifier,
        "build_and_run",
        lambda *_a, **_k: engine.Lab(ok=True, base="http://lab", cid="cid", host_port=1),
    )
    removed: list[str] = []
    monkeypatch.setattr(pipeline_mod.verifier, "docker_rm", removed.append)
    monkeypatch.setattr(pipeline_mod, "check_discoverability", _crawl)
    monkeypatch.setattr(pipeline_mod, "judge_usability", _judge)
    monkeypatch.setattr(pipeline_mod, "verify_exploit", _exploit)

    feedback = asyncio.run(
        pipeline_mod._validate_round(
            SimpleNamespace(id="crawl", identity=SimpleNamespace(auth_strength=None)),
            _plan(),
            Path("/tmp/wd"),
            LoggingSink(),
            pipeline_mod.SpawnMeta(),
            image_tag="t:1",
            contracts=_contracts(),
            dirty={"search", "catalog"},
        )
    )

    assert feedback == {}
    assert sorted(judged) == ["catalog", "search"]
    assert removed == ["cid"]
