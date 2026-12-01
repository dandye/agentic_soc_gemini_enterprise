"""Offline unit tests for AgentRegistry discovery, Cloud Run MCP auth, and ADK evals."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import ssl
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from a2a.types import AgentCard, AgentInterface
from google.adk.agents import BaseAgent, LlmAgent
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
from google.adk.cli import cli_eval
from google.adk.evaluation.eval_config import EvalConfig
from google.adk.evaluation.eval_metrics import RubricsBasedCriterion
from google.adk.evaluation.eval_set import EvalSet
from google.adk.tools.agent_tool import AgentTool


REPO_ROOT = Path(__file__).resolve().parent.parent
SOC_ORCH_PATH = REPO_ROOT / "governed_agents" / "soc_orchestrator" / "agent.py"
EVALS_DIR = REPO_ROOT / "governed_agents" / "evals"

CORE_URL_ENVS = (
    "CTI_RESEARCHER_URL",
    "THREAT_HUNTER_URL",
    "DETECTION_ENGINEER_URL",
    "TIER2_RESPONDER_URL",
    "WIZARD_AGENT_CARD_URL",
    "WIZARD_AGENT_URL",
)
CORE_AGENT_NAME_ENVS = (
    "CTI_RESEARCHER_AGENT_NAME",
    "THREAT_HUNTER_AGENT_NAME",
    "DETECTION_ENGINEER_AGENT_NAME",
    "TIER2_RESPONDER_AGENT_NAME",
    "WIZARD_AGENT_NAME",
)
CORE_DISPLAY_NAME_ENVS = (
    "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME",
    "THREAT_HUNTER_REGISTRY_DISPLAY_NAME",
    "DETECTION_ENGINEER_REGISTRY_DISPLAY_NAME",
    "TIER2_RESPONDER_REGISTRY_DISPLAY_NAME",
    "WIZARD_AGENT_REGISTRY_DISPLAY_NAME",
)
REGISTRY_SCOPE_ENVS = (
    "ENABLE_AGENT_REGISTRY_DISCOVERY",
    "AGENT_REGISTRY_PROJECT_ID",
    "AGENT_REGISTRY_LOCATION",
    "GOOGLE_CLOUD_PROJECT",
    "REGION",
    "GOOGLE_CLOUD_LOCATION",
)


def _load_soc_orchestrator(
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
) -> ModuleType:
    """Loads an isolated `soc_orchestrator/agent.py` instance with controlled env."""
    for key in (
        CORE_URL_ENVS
        + CORE_AGENT_NAME_ENVS
        + CORE_DISPLAY_NAME_ENVS
        + REGISTRY_SCOPE_ENVS
    ):
        monkeypatch.delenv(key, raising=False)
    for key, val in env.items():
        monkeypatch.setenv(key, val)

    mod_name = "test_isolated_soc_orchestrator_agent"
    spec = importlib.util.spec_from_file_location(mod_name, SOC_ORCH_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(mod_name, None)
    return mod


def _make_fake_remote_peer(
    name: str, url: str = "http://localhost:8000"
) -> RemoteA2aAgent:
    clean_name = name.replace("-", "_")
    card = AgentCard(
        name=clean_name,
        description=f"{clean_name} card",
        version="1.0.0",
        default_input_modes=["text/plain"],
        default_output_modes=["application/json"],
        capabilities={"streaming": False},
        skills=[],
        supported_interfaces=[
            AgentInterface(
                url=url,
                protocol_binding="HTTP_JSON",
                protocol_version="0.3",
            )
        ],
    )
    return RemoteA2aAgent(
        name=clean_name, description=f"{clean_name} desc", agent_card=card
    )


# ---------------------------------------------------------------------------
# Pattern 1: Dynamic AgentRegistry A2A Peer Discovery
# ---------------------------------------------------------------------------


def test_registry_discovery_via_explicit_agent_names_is_lazy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []

    class FakeAgentRegistry:

        def __init__(
            self, project_id: str, location: str, header_provider: Any = None
        ) -> None:
            calls.append(("init", (project_id, location)))

        def get_remote_a2a_agent(
            self, agent_name: str, httpx_client: Any = None
        ) -> RemoteA2aAgent:
            calls.append(("get_remote_a2a_agent", agent_name))
            return _make_fake_remote_peer(agent_name.rsplit("/", 1)[-1])

        def get_agent_info(self, agent_name: str) -> dict[str, Any]:
            calls.append(("get_agent_info", agent_name))
            short = agent_name.rsplit("/", 1)[-1]
            return {
                "card": {
                    "type": "A2A_AGENT_CARD",
                    "content": {
                        "url": f"https://us-central1-aiplatform.googleapis.com/v1beta1/{short}/a2a"
                    },
                }
            }

    import google.adk.integrations.agent_registry as agent_registry_mod
    from google.auth.transport import mtls

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", FakeAgentRegistry)
    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: False)
    monkeypatch.setattr(mtls, "has_default_client_cert_source", lambda: True)

    mod = _load_soc_orchestrator(
        monkeypatch,
        {
            "ENABLE_AGENT_REGISTRY_DISCOVERY": "false",
            "CTI_RESEARCHER_AGENT_NAME": "projects/demo-proj/locations/us-central1/agents/cti-1",
            "THREAT_HUNTER_AGENT_NAME": "projects/demo-proj/locations/us-central1/agents/hunter-1",
            "DETECTION_ENGINEER_AGENT_NAME": "projects/demo-proj/locations/us-central1/agents/detect-1",
            "TIER2_RESPONDER_AGENT_NAME": "projects/demo-proj/locations/us-central1/agents/tier2-1",
        },
    )

    assert calls == []
    assert mod._has_registry_targets() is True
    assert mod.orchestrator_peers == []

    runner_1 = mod._get_runner()
    runner_2 = mod._get_runner()
    assert runner_1 is runner_2
    assert calls[0] == ("init", ("demo-proj", "us-central1"))
    assert [t.name for t in mod.orchestrator_llm.tools] == [
        "CTI_Researcher",
        "Threat_Hunter",
        "Detection_Engineer",
        "Tier2_Responder",
    ]
    for peer in mod.orchestrator_peers:
        iface = peer._agent_card.supported_interfaces[0]
        assert ".mtls.googleapis.com" not in iface.url
        assert iface.url.startswith("https://us-central1-aiplatform.googleapis.com/")


def test_registry_discovery_via_display_name_picks_newest_exact_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    list_queries: list[str] = []
    selected_names: list[str] = []

    class FakeAgentRegistry:

        def __init__(
            self, project_id: str, location: str, header_provider: Any = None
        ) -> None:
            self.project_id = project_id
            self.location = location

        def list_agents(self, filter_str: str = "") -> dict[str, Any]:
            list_queries.append(filter_str)
            if "cti_display" in filter_str:
                return {
                    "agents": [
                        {
                            "name": "projects/p/locations/us-central1/agents/cti-old",
                            "displayName": "cti_display",
                            "updateTime": "2026-01-01T00:00:00Z",
                        },
                        {
                            "name": "projects/p/locations/us-central1/agents/cti-prefix-ignored",
                            "displayName": "cti_display_v2",
                            "updateTime": "2026-12-01T00:00:00Z",
                        },
                        {
                            "name": "projects/p/locations/us-central1/agents/cti-new",
                            "displayName": "cti_display",
                            "updateTime": "2026-02-01T00:00:00Z",
                        },
                    ]
                }
            display = filter_str.split('"', 2)[1]
            return {
                "agents": [
                    {
                        "name": f"projects/p/locations/us-central1/agents/{display}",
                        "displayName": display,
                        "updateTime": "2026-02-01T00:00:00Z",
                    }
                ]
            }

        def get_remote_a2a_agent(
            self, agent_name: str, httpx_client: Any = None
        ) -> RemoteA2aAgent:
            selected_names.append(agent_name)
            return _make_fake_remote_peer(agent_name.rsplit("/", 1)[-1])

        def get_agent_info(self, agent_name: str) -> dict[str, Any]:
            return {
                "protocols": [
                    {
                        "interfaces": [
                            {
                                "url": f"https://gateway.example/{agent_name.rsplit('/', 1)[-1]}"
                            }
                        ]
                    }
                ]
            }

    import google.adk.integrations.agent_registry as agent_registry_mod
    from google.auth.transport import mtls

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", FakeAgentRegistry)
    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: False)

    mod = _load_soc_orchestrator(
        monkeypatch,
        {
            "ENABLE_AGENT_REGISTRY_DISCOVERY": "true",
            "AGENT_REGISTRY_PROJECT_ID": "p",
            "AGENT_REGISTRY_LOCATION": "us-central1",
            "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME": "cti_display",
            "THREAT_HUNTER_REGISTRY_DISPLAY_NAME": "hunter_display",
            "DETECTION_ENGINEER_REGISTRY_DISPLAY_NAME": "detect_display",
            "TIER2_RESPONDER_REGISTRY_DISPLAY_NAME": "tier2_display",
        },
    )
    mod._get_runner()

    assert 'displayName="cti_display"' in list_queries
    assert selected_names[0] == "projects/p/locations/us-central1/agents/cti-new"
    assert (
        mod.orchestrator_peers[0]._agent_card.supported_interfaces[0].url
        == "https://gateway.example/cti-new"
    )


def test_registry_lookup_failure_falls_back_to_static_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailingAgentRegistry:

        def __init__(
            self, project_id: str, location: str, header_provider: Any = None
        ) -> None:
            pass

        def list_agents(self, filter_str: str = "") -> dict[str, Any]:
            raise RuntimeError("transient AgentRegistry failure")

    import google.adk.integrations.agent_registry as agent_registry_mod
    from google.auth.transport import mtls

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", FailingAgentRegistry)
    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: False)

    mod = _load_soc_orchestrator(
        monkeypatch,
        {
            "ENABLE_AGENT_REGISTRY_DISCOVERY": "true",
            "AGENT_REGISTRY_PROJECT_ID": "p",
            "AGENT_REGISTRY_LOCATION": "us-central1",
            "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME": "cti_display",
            "CTI_RESEARCHER_URL": "https://static.example/cti",
            "THREAT_HUNTER_URL": "https://static.example/hunter",
            "DETECTION_ENGINEER_URL": "https://static.example/detect",
            "TIER2_RESPONDER_URL": "https://static.example/tier2",
        },
    )
    mod._get_runner()
    assert len(mod.orchestrator_peers) == 4
    assert (
        mod.orchestrator_peers[0]._agent_card.supported_interfaces[0].url
        == "https://static.example/cti"
    )


def test_registry_client_init_failure_falls_back_and_reraises_when_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class ExplodingAgentRegistry:

        def __init__(
            self, project_id: str, location: str, header_provider: Any = None
        ) -> None:
            raise RuntimeError("AgentRegistry constructor failure")

    import google.adk.integrations.agent_registry as agent_registry_mod
    from google.auth.transport import mtls

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", ExplodingAgentRegistry)
    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: False)

    mod_with_fallbacks = _load_soc_orchestrator(
        monkeypatch,
        {
            "ENABLE_AGENT_REGISTRY_DISCOVERY": "true",
            "AGENT_REGISTRY_PROJECT_ID": "p",
            "AGENT_REGISTRY_LOCATION": "us-central1",
            "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME": "cti_display",
            "CTI_RESEARCHER_URL": "https://static.example/cti",
            "THREAT_HUNTER_URL": "https://static.example/hunter",
            "DETECTION_ENGINEER_URL": "https://static.example/detect",
            "TIER2_RESPONDER_URL": "https://static.example/tier2",
        },
    )
    mod_with_fallbacks._get_runner()
    assert len(mod_with_fallbacks.orchestrator_peers) == 4
    assert (
        mod_with_fallbacks.orchestrator_peers[0]._agent_card.supported_interfaces[0].url
        == "https://static.example/cti"
    )

    mod_missing_fallbacks = _load_soc_orchestrator(
        monkeypatch,
        {
            "ENABLE_AGENT_REGISTRY_DISCOVERY": "true",
            "AGENT_REGISTRY_PROJECT_ID": "p",
            "AGENT_REGISTRY_LOCATION": "us-central1",
            "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME": "cti_display",
        },
    )
    with pytest.raises(RuntimeError, match="AgentRegistry constructor failure"):
        mod_missing_fallbacks._get_runner()


def test_patch_peer_agent_card_repairs_empty_and_localhost_interfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_soc_orchestrator(
        monkeypatch,
        {
            "A2A_TENANT": "tenant-1",
            "CTI_RESEARCHER_URL": "https://static.example/cti",
            "THREAT_HUNTER_URL": "https://static.example/hunter",
            "DETECTION_ENGINEER_URL": "https://static.example/detect",
            "TIER2_RESPONDER_URL": "https://static.example/tier2",
        },
    )

    localhost_peer = _make_fake_remote_peer("cti", url="http://localhost:8080/a2a")
    mod._patch_peer_agent_card(localhost_peer, "https://prod.example/cti/")
    assert (
        localhost_peer._agent_card.supported_interfaces[0].url
        == "https://prod.example/cti"
    )
    assert localhost_peer._agent_card.supported_interfaces[0].tenant == "tenant-1"

    empty_card = AgentCard(
        name="empty",
        description="empty",
        version="1.0.0",
        default_input_modes=["text/plain"],
        default_output_modes=["application/json"],
        capabilities={"streaming": False},
        skills=[],
        supported_interfaces=[],
    )
    empty_peer = RemoteA2aAgent(
        name="empty", description="empty", agent_card=empty_card
    )
    mod._patch_peer_agent_card(empty_peer, "https://prod.example/hunter/")
    assert len(empty_peer._agent_card.supported_interfaces) == 1
    assert (
        empty_peer._agent_card.supported_interfaces[0].url
        == "https://prod.example/hunter"
    )


def test_mtls_flag_gating_and_ssl_context_building(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from google.auth.transport import mtls

    mod = _load_soc_orchestrator(
        monkeypatch,
        {
            "CTI_RESEARCHER_URL": "https://static.example/cti",
            "THREAT_HUNTER_URL": "https://static.example/hunter",
            "DETECTION_ENGINEER_URL": "https://static.example/detect",
            "TIER2_RESPONDER_URL": "https://static.example/tier2",
        },
    )

    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: False)
    monkeypatch.setattr(mtls, "has_default_client_cert_source", lambda: True)
    assert mod._should_use_mtls() is False
    assert (
        mod._rewrite_mtls_url(
            "https://us-central1-aiplatform.googleapis.com/v1/projects/p",
            mod._should_use_mtls(),
        )
        == "https://us-central1-aiplatform.googleapis.com/v1/projects/p"
    )
    assert mod._build_a2a_http_client(False) is mod._a2a_http_client

    loaded: list[tuple[str, str]] = []

    class DummySSLContext:

        def load_cert_chain(self, certfile: str, keyfile: str) -> None:
            assert Path(certfile).read_bytes() == b"CERT"
            assert Path(keyfile).read_bytes() == b"KEY"
            loaded.append((certfile, keyfile))

    monkeypatch.setattr(mtls, "should_use_client_cert", lambda: True)
    monkeypatch.setattr(mtls, "has_default_client_cert_source", lambda: True)
    monkeypatch.setattr(
        mtls, "default_client_cert_source", lambda: (lambda: (b"CERT", b"KEY"))
    )
    monkeypatch.setattr(ssl, "create_default_context", lambda: DummySSLContext())

    assert mod._should_use_mtls() is True
    assert (
        mod._rewrite_mtls_url(
            "https://us-central1-aiplatform.googleapis.com/v1/projects/p",
            True,
        )
        == "https://us-central1-aiplatform.mtls.googleapis.com/v1/projects/p"
    )
    assert (
        mod._rewrite_mtls_url(
            "https://dataconnect.us.rep.googleapis.com/v1/projects/p",
            True,
        )
        == "https://dataconnect.us.rep.googleapis.com/v1/projects/p"
    )
    client = mod._build_a2a_http_client(True)
    assert client is not mod._a2a_http_client
    assert len(loaded) == 1
    assert not Path(loaded[0][0]).exists()
    assert not Path(loaded[0][1]).exists()


# ---------------------------------------------------------------------------
# Pattern 2: Private Cloud Run (*.run.app) OIDC & Agent Registry MCP Auth
# ---------------------------------------------------------------------------


def _auth_module():
    return importlib.import_module(
        "governed_agents.shared_decision_guards.cloud_run_mcp_auth"
    )


def test_extract_audience_normalizes_and_validates() -> None:
    mod = _auth_module()
    assert (
        mod.extract_audience("https://secops-mcp-1234.us-central1.run.app/mcp?foo=bar")
        == "https://secops-mcp-1234.us-central1.run.app"
    )
    with pytest.raises(ValueError):
        mod.extract_audience("not-a-url")
    with pytest.raises(ValueError):
        mod.extract_audience("ftp://secops-mcp-1234.us-central1.run.app/mcp")


def test_fetch_unbound_oidc_token_prefers_user_adc_id_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _auth_module()
    import google.auth
    from google.oauth2 import id_token

    fake_creds = SimpleNamespace(valid=True, id_token="adc-id-token-jwt")  # noqa: S106
    monkeypatch.setattr(google.auth, "default", lambda scopes=None: (fake_creds, "p"))

    def _fail_fetch(*args: Any, **kwargs: Any) -> str:
        raise AssertionError("fetch_id_token should not run when ADC carries id_token")

    monkeypatch.setattr(id_token, "fetch_id_token", _fail_fetch)
    assert (
        mod.fetch_unbound_oidc_token("https://mcp.example.run.app")
        == "adc-id-token-jwt"
    )


def test_fetch_unbound_oidc_token_passes_bind_id_token_false_and_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _auth_module()
    import google.auth
    from google.oauth2 import id_token

    monkeypatch.setattr(
        google.auth,
        "default",
        lambda scopes=None: (SimpleNamespace(valid=True, id_token=None), "p"),
    )

    recorded: list[tuple[Any, ...]] = []

    def fake_fetch(req: Any, aud: str, **kwargs: Any) -> str:
        recorded.append((aud, kwargs))
        return "unbound-oidc-jwt"

    monkeypatch.setattr(id_token, "fetch_id_token", fake_fetch)
    assert (
        mod.fetch_unbound_oidc_token("https://mcp.example.run.app", request=object())
        == "unbound-oidc-jwt"
    )
    assert recorded == [("https://mcp.example.run.app", {"bind_id_token": False})]

    two_arg_calls: list[str] = []

    def legacy_fetch(req: Any, aud: str) -> str:
        two_arg_calls.append(aud)
        return "legacy-oidc-jwt"

    monkeypatch.setattr(id_token, "fetch_id_token", legacy_fetch)
    assert (
        mod.fetch_unbound_oidc_token("https://mcp.example.run.app", request=object())
        == "legacy-oidc-jwt"
    )
    assert two_arg_calls == ["https://mcp.example.run.app"]


def test_make_cloud_run_mcp_header_provider_attaches_expected_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _auth_module()
    import google.auth

    monkeypatch.setattr(mod, "fetch_unbound_oidc_token", lambda aud: f"oidc-for-{aud}")
    fake_oauth_creds = SimpleNamespace(valid=False, token="oauth-access-token")  # noqa: S106
    fake_oauth_creds.refresh = lambda _req: setattr(fake_oauth_creds, "valid", True)
    monkeypatch.setattr(
        google.auth, "default", lambda scopes=None: (fake_oauth_creds, "demo-proj")
    )

    minimal = mod.make_cloud_run_mcp_header_provider("https://svc.a.run.app/mcp")
    assert minimal(None) == {"Authorization": "Bearer oidc-for-https://svc.a.run.app"}

    full = mod.make_cloud_run_mcp_header_provider(
        "https://svc.a.run.app/mcp",
        project_id="demo-proj",
        forward_oauth=True,
        extra_headers={"X-Custom-Header": "yes"},
    )
    assert full(None) == {
        "Authorization": "Bearer oidc-for-https://svc.a.run.app",
        "X-Forwarded-Authorization": "Bearer oauth-access-token",
        "X-Goog-User-Project": "demo-proj",
        "X-Custom-Header": "yes",
    }


def test_build_registry_cloud_run_mcp_toolset_discovers_url_and_wires_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _auth_module()
    import google.adk.integrations.agent_registry as agent_registry_mod
    import google.auth

    captured: dict[str, Any] = {}

    class FakeRegistry:

        def __init__(
            self, project_id: str, location: str, header_provider: Any = None
        ) -> None:
            captured["project_id"] = project_id
            captured["location"] = location
            captured["header_provider"] = header_provider

        def get_mcp_server(self, name: str) -> dict[str, Any]:
            captured["server_lookup"] = name
            return {"interfaces": [{"url": "https://wiz-mcp-xyz.a.run.app/mcp"}]}

        def get_mcp_toolset(self, mcp_server_name: str) -> str:
            captured["toolset_lookup"] = mcp_server_name
            return "fake-mcp-toolset"

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", FakeRegistry)
    monkeypatch.setattr(mod, "fetch_unbound_oidc_token", lambda aud: f"oidc:{aud}")
    monkeypatch.setattr(
        google.auth,
        "default",
        lambda scopes=None: (SimpleNamespace(valid=True, token="oauth-tok"), "demo-proj"),  # noqa: S106
    )

    toolset = mod.build_registry_cloud_run_mcp_toolset(
        project_id="demo-proj",
        location="us-central1",
        mcp_server_name="projects/demo-proj/locations/us-central1/mcpServers/wiz",
        forward_oauth=True,
    )
    assert toolset == "fake-mcp-toolset"
    assert (
        captured["server_lookup"]
        == "projects/demo-proj/locations/us-central1/mcpServers/wiz"
    )
    assert (
        captured["toolset_lookup"]
        == "projects/demo-proj/locations/us-central1/mcpServers/wiz"
    )
    assert captured["header_provider"](None) == {
        "Authorization": "Bearer oidc:https://wiz-mcp-xyz.a.run.app",
        "X-Forwarded-Authorization": "Bearer oauth-tok",
        "X-Goog-User-Project": "demo-proj",
    }

    class MissingInterfaceRegistry(FakeRegistry):

        def get_mcp_server(self, name: str) -> dict[str, Any]:
            return {"interfaces": []}

    monkeypatch.setattr(agent_registry_mod, "AgentRegistry", MissingInterfaceRegistry)
    with pytest.raises(ValueError, match="interfaces\\[0\\]\\.url"):
        mod.build_registry_cloud_run_mcp_toolset("demo-proj", "us-central1", "srv")


# ---------------------------------------------------------------------------
# Pattern 3: ADK Delegation Rubric Evaluation Suite
# ---------------------------------------------------------------------------


def test_eval_config_and_evalset_validate_against_adk_schemas() -> None:
    cfg = EvalConfig.model_validate_json((EVALS_DIR / "test_config.json").read_text())
    assert "rubric_based_tool_use_quality_v1" in cfg.criteria
    assert cfg.criteria["response_match_score"] == 0.2
    rubric_criterion = cfg.criteria["rubric_based_tool_use_quality_v1"]
    parsed_rubric = RubricsBasedCriterion.model_validate(rubric_criterion.model_dump())
    assert parsed_rubric.threshold == 0.8
    assert parsed_rubric.judge_model_options.judge_model == "gemini-3.8-flash"
    assert [r.rubric_id for r in parsed_rubric.rubrics] == [
        "appropriate_specialist_delegation",
        "governance_no_self_refusal",
    ]

    evalset = EvalSet.model_validate_json(
        (EVALS_DIR / "soc_orchestrator.evalset.json").read_text()
    )
    assert [case.eval_id for case in evalset.eval_cases] == [
        "cti_only_hash_lookup",
        "hunter_only_udm_alerts",
        "detection_only_yaral2_validation",
        "tier2_containment_with_chg_ticket",
        "compound_hunt_before_isolate",
    ]

    allowed_tool_names = {
        "CTI_Researcher",
        "Threat_Hunter",
        "Detection_Engineer",
        "Tier2_Responder",
    }
    for case in evalset.eval_cases:
        assert case.conversation
        for inv in case.conversation:
            assert inv.intermediate_data is not None
            for call in inv.intermediate_data.tool_uses:
                assert call.name in allowed_tool_names
                assert isinstance((call.args or {}).get("request"), str)


def test_eval_agent_stub_mode_is_base_agent_and_matches_tool_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in CORE_URL_ENVS + CORE_AGENT_NAME_ENVS + CORE_DISPLAY_NAME_ENVS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GOVERNED_EVAL_MODE", "stub")

    eval_agent_mod = importlib.import_module(
        "governed_agents.evals.soc_orchestrator_eval.agent"
    )
    eval_agent_mod = importlib.reload(eval_agent_mod)

    assert isinstance(eval_agent_mod.root_agent, BaseAgent)
    assert isinstance(eval_agent_mod.root_agent, LlmAgent)
    assert [t.name for t in eval_agent_mod.root_agent.tools] == [
        "CTI_Researcher",
        "Threat_Hunter",
        "Detection_Engineer",
        "Tier2_Responder",
    ]

    # Verify ADK's CLI loader resolves root_agent directly from the eval package directory.
    loaded_app, loaded_root = asyncio.run(
        cli_eval.get_app_or_root_agent(str(EVALS_DIR / "soc_orchestrator_eval"))
    )
    assert loaded_app is None
    assert isinstance(loaded_root, LlmAgent)

    for tool in eval_agent_mod.root_agent.tools:
        decl = tool._get_declaration()
        assert decl is not None
        if decl.parameters is not None:
            props = decl.parameters.properties or {}
        else:
            props = (decl.parameters_json_schema or {}).get("properties", {})
        assert "request" in props
        out = json.loads(tool.func("test lookup request"))
        assert out["status"] == "ok"
        assert out["echo_request"] == "test lookup request"


def test_eval_agent_live_mode_wraps_orchestrator_peers_in_agent_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eval_agent_mod = importlib.import_module(
        "governed_agents.evals.soc_orchestrator_eval.agent"
    )
    fake_peers = [
        _make_fake_remote_peer("CTI_Researcher", url="https://example.invalid/cti"),
        _make_fake_remote_peer("Threat_Hunter", url="https://example.invalid/hunter"),
    ]
    monkeypatch.setattr(
        eval_agent_mod._soc_orch, "_resolve_orchestrator_peers", lambda: fake_peers
    )

    live_agent = eval_agent_mod.build_eval_agent(mode="live")
    assert isinstance(live_agent, LlmAgent)
    assert len(live_agent.tools) == 2
    assert all(isinstance(tool, AgentTool) for tool in live_agent.tools)
    assert [tool.name for tool in live_agent.tools] == [
        "CTI_Researcher",
        "Threat_Hunter",
    ]
