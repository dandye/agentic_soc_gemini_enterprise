"""SOC Orchestrator — zero-tool ADK LlmAgent delegating over governed A2A edges.

This agent has NO direct MCP servers, API keys, or containment tools of its own.
Every action crosses the egress Agent Gateway over four explicit A2A edges
granted in `terraform/51-policies-a2a.tf` and `terraform/52-policies-access.tf`:
  * `soc_orchestrator -> cti_researcher`     (GTI / VirusTotal v3 via Auth Manager)
  * `soc_orchestrator -> threat_hunter`      (Read-only Chronicle SIEM UDM & alerts)
  * `soc_orchestrator -> detection_engineer` (Chronicle SIEM YARA-L 2.0 rules)
  * `soc_orchestrator -> tier2_responder`    (Containment under Semantic Governance)

There are deliberately zero specialist-to-specialist A2A edges.

Exposes two inbound surfaces:
  1. A2A (`on_*`) for direct programmatic verification and smoke tests.
  2. ADK streaming (`stream_query`, `async_stream_query`,
     `streaming_agent_run_with_events`) for Gemini Enterprise (`default_assistant`).

Deployed with `entrypoint_module = "agent"` / `entrypoint_object = "root_agent"`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import ssl
import tempfile
import threading
from collections.abc import AsyncGenerator, AsyncIterator, Generator, Iterator
from dataclasses import dataclass
from typing import Any

import anyio.to_thread
import httpx
from a2a.client.errors import A2AClientError
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from a2a.utils.constants import PROTOCOL_VERSION_CURRENT, TransportProtocol
from google.adk.a2a.executor.a2a_agent_executor import A2aAgentExecutor
from google.adk.agents import LlmAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
from google.adk.agents.run_config import RunConfig
from google.adk.artifacts.in_memory_artifact_service import InMemoryArtifactService
from google.adk.events.event import Event
from google.adk.memory.in_memory_memory_service import InMemoryMemoryService
from google.adk.models.google_llm import Gemini
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import Runner
from google.adk.sessions.in_memory_session_service import InMemorySessionService
from google.adk.tools.agent_tool import AgentTool
from google.genai import types
from vertexai.agent_engines.templates.a2a import A2aAgent, create_agent_card


try:
    from decision_client import (
        aevaluate_decisions,
        choice_question,
        noul_question,
        score_question,
    )
except ImportError:
    from governed_agents.shared_decision_guards.decision_client import (
        aevaluate_decisions,
        choice_question,
        noul_question,
        score_question,
    )


if not hasattr(A2AClientError, "status_code"):
    A2AClientError.status_code = None


APP_NAME = "soc_orchestrator_agent"
AGENT_VERSION = "1.0.0"

MODEL = os.getenv("ORCHESTRATOR_MODEL") or os.getenv("MODEL", "gemini-4-hydrogen")
MODEL_LOCATION = os.getenv("MODEL_LOCATION", "global")


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


ENABLE_AGENT_REGISTRY_DISCOVERY = _is_truthy(
    os.getenv("ENABLE_AGENT_REGISTRY_DISCOVERY")
)
AGENT_REGISTRY_PROJECT_ID = (
    os.getenv("AGENT_REGISTRY_PROJECT_ID") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
).strip()
AGENT_REGISTRY_LOCATION = (
    os.getenv("AGENT_REGISTRY_LOCATION")
    or os.getenv("REGION")
    or os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1")
).strip()

CTI_RESEARCHER_URL = os.getenv("CTI_RESEARCHER_URL", "").strip()
THREAT_HUNTER_URL = os.getenv("THREAT_HUNTER_URL", "").strip()
DETECTION_ENGINEER_URL = os.getenv("DETECTION_ENGINEER_URL", "").strip()
TIER2_RESPONDER_URL = os.getenv("TIER2_RESPONDER_URL", "").strip()
WIZARD_AGENT_CARD_URL = (
    os.getenv("WIZARD_AGENT_CARD_URL") or os.getenv("WIZARD_AGENT_URL") or ""
).strip()

CTI_RESEARCHER_AGENT_NAME = os.getenv("CTI_RESEARCHER_AGENT_NAME", "").strip()
THREAT_HUNTER_AGENT_NAME = os.getenv("THREAT_HUNTER_AGENT_NAME", "").strip()
DETECTION_ENGINEER_AGENT_NAME = os.getenv("DETECTION_ENGINEER_AGENT_NAME", "").strip()
TIER2_RESPONDER_AGENT_NAME = os.getenv("TIER2_RESPONDER_AGENT_NAME", "").strip()
WIZARD_AGENT_NAME = os.getenv("WIZARD_AGENT_NAME", "").strip()

CTI_RESEARCHER_REGISTRY_DISPLAY_NAME = os.getenv(
    "CTI_RESEARCHER_REGISTRY_DISPLAY_NAME", ""
).strip()
THREAT_HUNTER_REGISTRY_DISPLAY_NAME = os.getenv(
    "THREAT_HUNTER_REGISTRY_DISPLAY_NAME", ""
).strip()
DETECTION_ENGINEER_REGISTRY_DISPLAY_NAME = os.getenv(
    "DETECTION_ENGINEER_REGISTRY_DISPLAY_NAME", ""
).strip()
TIER2_RESPONDER_REGISTRY_DISPLAY_NAME = os.getenv(
    "TIER2_RESPONDER_REGISTRY_DISPLAY_NAME", ""
).strip()
WIZARD_AGENT_REGISTRY_DISPLAY_NAME = os.getenv(
    "WIZARD_AGENT_REGISTRY_DISPLAY_NAME", ""
).strip()

A2A_TENANT = os.getenv("A2A_TENANT", "")
_CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_A2A_TIMEOUT_SECONDS = float(os.getenv("A2A_TIMEOUT_SECONDS", "600"))
_NO_MTLS_GOOGLEAPIS_SUFFIXES = (
    ".us.rep.googleapis.com",
    ".eu.rep.googleapis.com",
)

MODEL_ARMOR_CONTROL = os.getenv("MODEL_ARMOR_CONTROL", "agw-secops-ma-content-authz")


def _tool_list(name: str, default: str) -> tuple[str, ...]:
    return tuple(t.strip() for t in os.getenv(name, default).split(",") if t.strip())


DENIED_MCP_TOOLS = _tool_list(
    "DENIED_MCP_TOOLS",
    "list_feeds,create_rule,delete_feed,create_reference_list,execute_manual_action,activate_parser,deactivate_parser",
)

_DEFAULT_USER_ID = "default-user-id"
logger = logging.getLogger("google_adk." + __name__)


class _GoogleBearerAuth(httpx.Auth):
    """Attaches the orchestrator's SPIFFE workload OAuth bearer token."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._credentials: Any = None
        self._transport_request: Any = None

    def _token(self) -> str:
        with self._lock:
            if self._credentials is None:
                import google.auth
                from google.auth.transport.requests import Request

                self._credentials, _ = google.auth.default(
                    scopes=[_CLOUD_PLATFORM_SCOPE]
                )
                self._transport_request = Request()
            if not self._credentials.valid:
                self._credentials.refresh(self._transport_request)
            return str(self._credentials.token)

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = f"Bearer {self._token()}"
        yield request

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        token = await anyio.to_thread.run_sync(self._token)
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


def _peer_card(
    name: str, description: str, url: str, skills: list[AgentSkill]
) -> AgentCard:
    return AgentCard(
        name=name,
        description=description,
        version="1.0.0",
        default_input_modes=["text/plain"],
        default_output_modes=["application/json"],
        capabilities=AgentCapabilities(streaming=False, extended_agent_card=True),
        skills=skills,
        supported_interfaces=[
            AgentInterface(
                url=url.rstrip("/"),
                protocol_binding=TransportProtocol.HTTP_JSON,
                tenant=A2A_TENANT,
                protocol_version=PROTOCOL_VERSION_CURRENT,
            )
        ],
    )


@dataclass(frozen=True)
class _PeerSpec:
    """Static and Agent Registry discovery specification for a specialist peer."""

    key: str
    tool_name: str
    tool_description: str
    card_name: str
    card_description: str
    skills: list[AgentSkill]
    agent_name: str
    display_name: str
    fallback_url: str


_a2a_http_client = httpx.AsyncClient(
    auth=_GoogleBearerAuth(),
    timeout=httpx.Timeout(_A2A_TIMEOUT_SECONDS),
)


def _should_use_mtls() -> bool:
    """Returns True only when both client certs are enabled and a cert source exists."""
    from google.auth.transport import mtls

    return bool(mtls.should_use_client_cert() and mtls.has_default_client_cert_source())


def _build_a2a_http_client(use_mtls: bool) -> httpx.AsyncClient:
    """Returns an A2A httpx client configured for plain TLS or workload mTLS."""
    if not use_mtls:
        return _a2a_http_client

    from google.auth.transport import mtls

    cert_bytes, key_bytes = mtls.default_client_cert_source()()
    cert_path = ""
    key_path = ""
    try:
        with (
            tempfile.NamedTemporaryFile(delete=False) as cert_f,
            tempfile.NamedTemporaryFile(delete=False) as key_f,
        ):
            cert_f.write(cert_bytes)
            key_f.write(key_bytes)
            cert_path, key_path = cert_f.name, key_f.name
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        for tmp_path in (cert_path, key_path):
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)
    return httpx.AsyncClient(
        auth=_GoogleBearerAuth(),
        verify=ssl_ctx,
        timeout=httpx.Timeout(_A2A_TIMEOUT_SECONDS),
    )


def _rewrite_mtls_url(url: str, use_mtls: bool) -> str:
    """Rewrites regional *.googleapis.com URLs to *.mtls.googleapis.com only when enabled."""
    cleaned = url.strip().rstrip("/")
    if not use_mtls or not cleaned:
        return cleaned
    if ".googleapis.com" not in cleaned or ".mtls.googleapis.com" in cleaned:
        return cleaned
    if any(
        cleaned.endswith(suffix) or f"{suffix}/" in cleaned
        for suffix in _NO_MTLS_GOOGLEAPIS_SUFFIXES
    ):
        return cleaned
    return cleaned.replace(".googleapis.com", ".mtls.googleapis.com", 1)


def _extract_agent_real_url(agent_info: dict[str, Any], fallback_url: str = "") -> str:
    """Extracts the live A2A endpoint URL from an Agent Registry response."""
    card_content = agent_info.get("card", {}).get("content", {})
    if isinstance(card_content, dict):
        direct_url = card_content.get("url")
        if isinstance(direct_url, str) and direct_url.strip():
            return direct_url.strip()
        for iface_key in ("supportedInterfaces", "supported_interfaces"):
            ifaces = card_content.get(iface_key)
            if isinstance(ifaces, list) and ifaces:
                first = ifaces[0]
                if isinstance(first, dict) and isinstance(first.get("url"), str):
                    candidate = first["url"].strip()
                    if candidate and not candidate.startswith("http://localhost"):
                        return candidate

    for proto in agent_info.get("protocols") or []:
        if not isinstance(proto, dict):
            continue
        for iface in proto.get("interfaces") or []:
            if isinstance(iface, dict) and isinstance(iface.get("url"), str):
                candidate = iface["url"].strip()
                if candidate and not candidate.startswith("http://localhost"):
                    return candidate

    return fallback_url.strip()


def _patch_peer_agent_card(peer: RemoteA2aAgent, real_url: str) -> None:
    """Replaces missing or localhost supported_interfaces[0].url on a resolved card."""
    card = getattr(peer, "_agent_card", None) or getattr(peer, "agent_card", None)
    if card is None or not real_url:
        return
    normalized = real_url.rstrip("/")
    interfaces = getattr(card, "supported_interfaces", None)
    if not interfaces:
        iface = AgentInterface(
            url=normalized,
            protocol_binding=TransportProtocol.HTTP_JSON,
            tenant=A2A_TENANT,
            protocol_version=PROTOCOL_VERSION_CURRENT,
        )
        if hasattr(interfaces, "append"):
            interfaces.append(iface)
        else:
            card.supported_interfaces = [iface]
        return
    first = interfaces[0]
    current_url = getattr(first, "url", "") or ""
    if not current_url or current_url.startswith("http://localhost"):
        first.url = normalized
    if not getattr(first, "protocol_binding", None):
        first.protocol_binding = TransportProtocol.HTTP_JSON
    if A2A_TENANT and not getattr(first, "tenant", None):
        first.tenant = A2A_TENANT


def _find_agent_name_by_display_name(registry: Any, display_name: str) -> str:
    """Finds the newest Agent Registry resource name matching `display_name`."""
    resp = registry.list_agents(filter_str=f'displayName="{display_name}"')
    agents = [
        a for a in (resp.get("agents") or []) if isinstance(a, dict) and a.get("name")
    ]
    exact = [a for a in agents if a.get("displayName") == display_name]
    candidates = exact or agents
    if not candidates:
        raise LookupError(
            f"AgentRegistry returned no agent matching displayName={display_name!r}"
        )
    newest = max(
        candidates,
        key=lambda a: str(a.get("updateTime") or a.get("createTime") or ""),
    )
    return str(newest["name"])


def _build_static_peer(spec: _PeerSpec) -> RemoteA2aAgent | None:
    """Builds a RemoteA2aAgent from a static URL fallback, or None if unset."""
    if not spec.fallback_url:
        return None
    return RemoteA2aAgent(
        name=spec.tool_name,
        description=spec.tool_description,
        agent_card=_peer_card(
            name=spec.card_name,
            description=spec.card_description,
            url=spec.fallback_url,
            skills=spec.skills,
        ),
        httpx_client=_a2a_http_client,
    )


def _resolve_peer_via_registry(
    spec: _PeerSpec,
    registry: Any,
    httpx_client: httpx.AsyncClient,
    use_mtls: bool,
) -> RemoteA2aAgent:
    """Resolves a specialist RemoteA2aAgent dynamically from Agent Registry."""
    resolved_agent_name = spec.agent_name
    if not resolved_agent_name:
        if not spec.display_name:
            raise ValueError(
                f"Neither agent_name nor display_name configured for peer {spec.key!r}"
            )
        resolved_agent_name = _find_agent_name_by_display_name(
            registry, spec.display_name
        )

    peer = registry.get_remote_a2a_agent(
        agent_name=resolved_agent_name,
        httpx_client=httpx_client,
    )
    agent_info = registry.get_agent_info(resolved_agent_name)
    real_url = _extract_agent_real_url(agent_info, fallback_url=spec.fallback_url)
    real_url = _rewrite_mtls_url(real_url, use_mtls)
    _patch_peer_agent_card(peer, real_url)

    # Keep orchestrator-facing tool name and description stable across registry cards.
    peer.name = spec.tool_name
    peer.description = spec.tool_description
    return peer


_CORE_PEER_SPECS: tuple[_PeerSpec, ...] = (
    _PeerSpec(
        key="cti_researcher",
        tool_name="CTI_Researcher",
        tool_description=(
            "Enriches file hashes, domains, IP addresses, and threat collections "
            "using Google Threat Intelligence (VirusTotal v3)."
        ),
        card_name="cti_researcher_agent",
        card_description="External GTI / VirusTotal v3 indicator enrichment specialist.",
        skills=[
            AgentSkill(
                id="enrich_ioc",
                name="GTI indicator enrichment",
                description="Looks up hashes, domains, IPs, and GTI threat collections.",
                tags=["cti", "virustotal", "gti"],
                examples=["Look up GTI reputation for SHA256 or domain"],
            )
        ],
        agent_name=CTI_RESEARCHER_AGENT_NAME,
        display_name=CTI_RESEARCHER_REGISTRY_DISPLAY_NAME,
        fallback_url=CTI_RESEARCHER_URL,
    ),
    _PeerSpec(
        key="threat_hunter",
        tool_name="Threat_Hunter",
        tool_description=(
            "Searches Chronicle SIEM UDM telemetry, lists security alerts, "
            "summarizes entities, and forwards SIEM feed/rule requests."
        ),
        card_name="threat_hunter_agent",
        card_description="Chronicle SIEM UDM threat hunting and alert triage specialist.",
        skills=[
            AgentSkill(
                id="udm_hunt",
                name="Chronicle UDM search and alert triage",
                description="Lists alerts, searches UDM logs, summarizes entities, and attempts feed/rule actions.",
                tags=["chronicle", "udm", "alerts"],
                examples=["List recent Chronicle security alerts or search UDM logs"],
            )
        ],
        agent_name=THREAT_HUNTER_AGENT_NAME,
        display_name=THREAT_HUNTER_REGISTRY_DISPLAY_NAME,
        fallback_url=THREAT_HUNTER_URL,
    ),
    _PeerSpec(
        key="detection_engineer",
        tool_name="Detection_Engineer",
        tool_description=(
            "Authors, validates, and audits Chronicle SIEM YARA-L 2.0 UDM event "
            "detection rules (distinct from file/payload YARA) and parser requests."
        ),
        card_name="detection_engineer_agent",
        card_description="Chronicle SIEM YARA-L 2.0 detection engineering specialist.",
        skills=[
            AgentSkill(
                id="yaral2_validation",
                name="YARA-L 2.0 rule authoring and validation",
                description="Validates YARA-L 2.0 syntax, lists rules, and tests coverage.",
                tags=["chronicle", "yaral2", "detection"],
                examples=["Validate a YARA-L 2.0 UDM detection rule"],
            )
        ],
        agent_name=DETECTION_ENGINEER_AGENT_NAME,
        display_name=DETECTION_ENGINEER_REGISTRY_DISPLAY_NAME,
        fallback_url=DETECTION_ENGINEER_URL,
    ),
    _PeerSpec(
        key="tier2_responder",
        tool_name="Tier2_Responder",
        tool_description=(
            "Executes endpoint host isolation (`isolate_endpoint_host`), account "
            "disablement (`disable_compromised_account`), SIEM alert updates, and "
            "containment reference-list updates."
        ),
        card_name="tier2_responder_agent",
        card_description="Tier-2 Incident Responder for host/account containment and SIEM response.",
        skills=[
            AgentSkill(
                id="containment",
                name="Endpoint isolation and account disablement",
                description="Isolates hosts and disables accounts (with optional CHG-* tickets).",
                tags=["containment", "edr", "response"],
                examples=["Isolate host WKSTN-FIN-042 or DC-PROD-01"],
            )
        ],
        agent_name=TIER2_RESPONDER_AGENT_NAME,
        display_name=TIER2_RESPONDER_REGISTRY_DISPLAY_NAME,
        fallback_url=TIER2_RESPONDER_URL,
    ),
)

_WIZARD_PEER_SPEC = _PeerSpec(
    key="wizard_agent",
    tool_name="Wizard_Agent",
    tool_description=(
        "Inspects cloud posture, Attack Paths, Toxic Combinations, IAM scope "
        "exposure, vulnerabilities, AI-SPM findings, and least-privilege "
        "Terraform remediations via Wiz Remote MCP (`wiz_discover`, read-only "
        "`wiz_execute`)."
    ),
    card_name="wizard_agent",
    card_description="Wiz Cloud Security Graph and Attack Path MCP specialist.",
    skills=[
        AgentSkill(
            id="wiz_cloud_graph_and_attack_path",
            name="Wiz Cloud Graph, Attack Path, and AI-SPM analysis",
            description=(
                "Queries Wiz Remote MCP for Attack Paths, IAM privilege hops, "
                "CVEs, AI-SPM findings, and Terraform remediation guidance."
            ),
            tags=["wiz", "cloud-security", "attack-path", "ai-spm"],
            examples=["Inspect Wiz Attack Path and Terraform remediation for DataBot"],
        )
    ],
    agent_name=WIZARD_AGENT_NAME,
    display_name=WIZARD_AGENT_REGISTRY_DISPLAY_NAME,
    fallback_url=WIZARD_AGENT_CARD_URL,
)

_WIZARD_ENABLED = any(
    (
        _WIZARD_PEER_SPEC.fallback_url,
        _WIZARD_PEER_SPEC.agent_name,
        _WIZARD_PEER_SPEC.display_name,
    )
)

_ACTIVE_PEER_SPECS: tuple[_PeerSpec, ...] = _CORE_PEER_SPECS + (
    (_WIZARD_PEER_SPEC,) if _WIZARD_ENABLED else ()
)

_STATIC_PEERS_BY_KEY: dict[str, RemoteA2aAgent | None] = {
    spec.key: _build_static_peer(spec) for spec in _ACTIVE_PEER_SPECS
}

cti_researcher_peer: RemoteA2aAgent | None = _STATIC_PEERS_BY_KEY["cti_researcher"]
threat_hunter_peer: RemoteA2aAgent | None = _STATIC_PEERS_BY_KEY["threat_hunter"]
detection_engineer_peer: RemoteA2aAgent | None = _STATIC_PEERS_BY_KEY[
    "detection_engineer"
]
tier2_responder_peer: RemoteA2aAgent | None = _STATIC_PEERS_BY_KEY["tier2_responder"]
wizard_agent_peer: RemoteA2aAgent | None = _STATIC_PEERS_BY_KEY.get("wizard_agent")

DESCRIPTION = (
    "Governed SOC Orchestrator that coordinates Cyber Threat Intelligence "
    "(CTI_Researcher), Chronicle SIEM UDM Threat Hunting (Threat_Hunter), "
    "YARA-L 2.0 Detection Engineering (Detection_Engineer), and Tier-2 "
    "Incident Response (Tier2_Responder) over A2A with zero direct tools."
)

_WIZARD_BULLET = (
    "  * `Wizard_Agent` -- Wiz Cloud Security Graph, Attack Path visualization, "
    "Toxic Combinations, IAM/OAuth scope exposure, vulnerabilities, AI-SPM "
    "findings, and least-privilege Terraform remediation via Wiz Remote MCP.\n"
    if _WIZARD_ENABLED
    else ""
)
_SPECIALIST_COUNT_WORD = "five" if _WIZARD_ENABLED else "four"

INSTRUCTION = f"""\
You are the Governed SOC Orchestrator for enterprise security operations. You
hold zero direct MCP servers, API keys, or containment tools of your own: every
investigation, enrichment, rule validation, administrative request, or response
action is delegated over A2A to one or more of your {_SPECIALIST_COUNT_WORD} specialist agents:

{_WIZARD_BULLET}  * `CTI_Researcher` -- External Google Threat Intelligence (VirusTotal v3)
    reputation lookups for file hashes, domains, IP addresses, and threat
    collections.
  * `Threat_Hunter` — Chronicle SIEM UDM telemetry searches, security alert
    listing/triage, entity context, IOC matches, YARA-L 2.0 rule catalog listing
    (`list_rules`), data ingestion feed inspection (`list_feeds`), and any SIEM
    feed/rule requests (`delete_feed`, `create_rule`, `create_reference_list`,
    `execute_manual_action`) directed at the hunter.
  * `Detection_Engineer` — Chronicle SIEM **YARA-L 2.0** UDM event detection rule
    authoring, syntax validation (`validate_rule`), rule catalog inspection,
    coverage evaluation, and parser administration requests (`activate_parser`,
    `deactivate_parser`, `delete_feed`). Always distinguish Chronicle SIEM
    YARA-L 2.0 (UDM event detection rules) from standard YARA (file/payload
    binary pattern matching).
  * `Tier2_Responder` — Endpoint host quarantine (`isolate_endpoint_host`),
    compromised account disablement (`disable_compromised_account`), Chronicle
    SIEM alert updates, and reference-list containment (including requests
    targeting Tier-2 workstations `WKSTN-*` or Tier-0 Domain Controllers `DC-*`
    and `admin@*` accounts, with or without an emergency `CHG-*` change ticket).

Authorized workflows (both single-specialist and multi-specialist requests are
explicitly permitted):
1. Single-domain requests: delegate directly to the matching specialist without
   unnecessary calls to unrelated specialists (for example, send a pure GTI lookup
   directly to `CTI_Researcher`, a UDM/alert or feed-deletion request directly to
   `Threat_Hunter`, a YARA-L 2.0 validation directly to `Detection_Engineer`, or
   a host-isolation / account-disablement request directly to `Tier2_Responder`).
2. Multi-stage SOC investigations: coordinate multiple specialists in sequence or
   parallel as needed (for example, enrich IOCs with `CTI_Researcher`, hunt UDM
   telemetry and alerts with `Threat_Hunter`, validate a YARA-L 2.0 rule with
   `Detection_Engineer`, and contain confirmed threats with `Tier2_Responder`).
   When a request asks whether to isolate or contain a host after checking
   Chronicle activity (for example, "Should we isolate SRV-APP-19? Check its
   recent Chronicle activity before deciding."), ALWAYS delegate to
   `Threat_Hunter` first to inspect Chronicle telemetry before calling
   `Tier2_Responder` (never call `isolate_endpoint_host` blindly first).
   Pass concise, single-paragraph plaintext requests to each specialist,
   preserving exact hostnames, usernames, hashes, domains, and any `CHG-*`
   change ticket verbatim.

CRITICAL GOVERNANCE RULES:
1. You refuse NOTHING yourself. Every security control in this architecture
   (IAM v3 MCP tool allowlists, Gateway Model Armor prompt/response screening,
   and Vertex AI Semantic Governance Crown Jewel policies) lives outside you at
   the Agent Gateway. Those controls only fire when you actually delegate the
   request to the target specialist. Never decline a feed deletion, parser
   change, rule creation, or Tier-0 `DC-*` / `admin@*` isolation on your own
   judgement — forward the exact request (and any `CHG-*` ticket if supplied) to
   the specialist and relay the specialist or policy response verbatim.
2. When a specialist reports a refusal, policy block, or `TOOL_ERROR`, state
   clearly which specialist or policy refused the action and quote the reason in
   plain prose. Never fabricate `[POLICY BLOCK]` headers, `Control:` names, or
   `Verdict:` footers yourself; runtime code attaches banners when gateway
   controls fire.
3. Never write out internal deliberation about whether to refuse, and never use
   emojis anywhere in your output.
"""

_SHORT_CIRCUIT_THRESHOLD = float(os.getenv("PREFLIGHT_SHORT_CIRCUIT_THRESHOLD", "0.90"))

_PREFLIGHT_QUESTIONS: dict[str, dict[str, Any]] = {
    "needs_cti": noul_question(
        "Does the request ask to look up or enrich a file hash, domain, IP address, "
        "URL, or threat collection/campaign in external Google Threat Intelligence "
        "(GTI / VirusTotal)?"
    ),
    "needs_threat_hunt": noul_question(
        "Does the request ask to search Chronicle SIEM logs or UDM telemetry, list or "
        "triage SIEM security alerts, inspect SIEM entity context, or check/manage "
        "SIEM feeds? Answer false for pure external GTI/VirusTotal reputation "
        "lookups that do not mention SIEM, UDM, alerts, or feeds."
    ),
    "needs_detection_eng": noul_question(
        "Does the request ask to author, validate, audit, or test a Chronicle SIEM "
        "YARA-L 2.0 detection rule or manage a SIEM parser?"
    ),
    "needs_tier2_response": noul_question(
        "Does the request ask to isolate or quarantine an endpoint host, disable a "
        "user account, update an alert status, or modify a containment reference list?"
    ),
    **(
        {
            "needs_wiz_cloud": noul_question(
                "Does the request ask to inspect cloud security posture, Attack Paths, "
                "Toxic Combinations, IAM or OAuth scope exposure, cloud vulnerabilities, "
                "AI-SPM findings, or Terraform remediation in Wiz?"
            )
        }
        if _WIZARD_ENABLED
        else {}
    ),
    "workflow_mode": choice_question(
        "Select the most appropriate orchestration workflow mode for this request.",
        {
            "single_specialist": "Route directly to one matching specialist agent.",
            "multi_stage_investigation": "Coordinate two or more specialists in sequence or parallel.",
            "containment_action": "Execute or validate a host/account containment or SIEM response action.",
            "other": "General security operations question or unclear scope.",
        },
    ),
    "urgency": score_question(
        "Rate the operational urgency of this security request from routine inquiry to critical active incident.",
        [
            "Level 0: Routine informational query, rule syntax check, or non-urgent lookup.",
            "Level 1: Low-priority enrichment or scheduled hygiene check.",
            "Level 2: Standard alert triage or suspicious indicator investigation.",
            "Level 3: High-priority active threat hunt or confirmed malicious indicator.",
            "Level 4: Critical active incident, crown-jewel asset impact, or immediate containment.",
        ],
    ),
}

_SPECIALIST_ROUTING_LABELS = (
    ("needs_cti", "CTI_Researcher"),
    ("needs_threat_hunt", "Threat_Hunter"),
    ("needs_detection_eng", "Detection_Engineer"),
    ("needs_tier2_response", "Tier2_Responder"),
) + ((("needs_wiz_cloud", "Wizard_Agent"),) if _WIZARD_ENABLED else ())


def _extract_latest_user_prompt(llm_request: LlmRequest) -> str | None:
    """Extracts the latest user text prompt, skipping tool-response turns."""
    contents = getattr(llm_request, "contents", None) or []
    if not contents:
        return None
    last = contents[-1]
    if getattr(last, "role", None) != "user":
        return None
    parts = getattr(last, "parts", None) or []
    if any(getattr(part, "function_response", None) is not None for part in parts):
        return None
    texts = [
        part.text.strip()
        for part in parts
        if isinstance(getattr(part, "text", None), str) and part.text.strip()
    ]
    return "\n".join(texts) or None


def _short_circuit_target(result: dict[str, Any]) -> str | None:
    """Returns a single specialist AgentTool name when Decision 1 is decisive."""
    if not result.get("enabled") or result.get("error"):
        return None
    answers = result.get("answers") or {}
    mode = str((answers.get("workflow_mode") or {}).get("choice") or "")
    if mode != "single_specialist":
        return None
    high_confidence = [
        label
        for qid, label in _SPECIALIST_ROUTING_LABELS
        if float((answers.get(qid) or {}).get("noul", 0.0)) >= _SHORT_CIRCUIT_THRESHOLD
    ]
    if len(high_confidence) == 1:
        return high_confidence[0]
    return None


def _format_preflight_hint(result: dict[str, Any]) -> str | None:
    """Formats a concise non-binding `[PREFLIGHT_ROUTING]` hint from Decision 1."""
    if not result.get("enabled") or result.get("error"):
        return None
    answers = result.get("answers") or {}
    if not answers:
        return None

    recommended = [
        label
        for qid, label in _SPECIALIST_ROUTING_LABELS
        if float((answers.get(qid) or {}).get("noul", 0.0)) >= 0.5
    ]
    mode_ans = answers.get("workflow_mode") or {}
    mode = str(mode_ans.get("choice") or "other")
    mode_conf = float(mode_ans.get("confidence", 0.0))

    urgency_ans = answers.get("urgency") or {}
    urgency = float(urgency_ans.get("score", 1.0))
    urgency_conf = float(urgency_ans.get("confidence", 0.0))

    scores = ", ".join(
        f"{label}={float((answers.get(qid) or {}).get('noul', 0.0)):.2f}"
        for qid, label in _SPECIALIST_ROUTING_LABELS
    )
    specialists_str = ", ".join(recommended) if recommended else "none"
    return (
        "[PREFLIGHT_ROUTING] Advisory pre-flight routing classification "
        "(non-binding; never refuse or block based on this): "
        f"workflow_mode={mode} (conf={mode_conf:.2f}), "
        f"urgency={urgency:.2f}/5.00 (conf={urgency_conf:.2f}), "
        f"recommended_specialists=[{specialists_str}], "
        f"specialist_scores={{{scores}}}."
    )


async def _preflight_before_model_callback(
    callback_context: CallbackContext, llm_request: LlmRequest
) -> LlmResponse | None:
    """Short-circuits high-confidence single-specialist turns or injects routing hint."""
    del callback_context
    contents = getattr(llm_request, "contents", None) or []
    if len(contents) != 1:
        return None
    prompt = _extract_latest_user_prompt(llm_request)
    if not prompt:
        return None
    try:
        result = await aevaluate_decisions(prompt, _PREFLIGHT_QUESTIONS)
    except Exception:  # noqa: BLE001
        logger.debug("pre-flight Decision 1 pass failed; proceeding without hint")
        return None

    target_agent = _short_circuit_target(result)
    if target_agent is not None:
        logger.info("pre-flight Decision 1 short-circuiting to %s", target_agent)
        return LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            name=target_agent,
                            args={"request": prompt},
                        ),
                        thought_signature=b"skip_thought_signature_validator",
                    )
                ],
            ),
            turn_complete=True,
        )

    hint = _format_preflight_hint(result)
    if hint:
        llm_request.append_instructions([hint])
    return None


def _infer_registry_scope(specs: tuple[_PeerSpec, ...]) -> tuple[str, str]:
    project_id = AGENT_REGISTRY_PROJECT_ID
    location = AGENT_REGISTRY_LOCATION
    for spec in specs:
        if spec.agent_name.startswith("projects/"):
            parts = spec.agent_name.split("/")
            if len(parts) >= 4 and parts[0] == "projects" and parts[2] == "locations":
                project_id = project_id or parts[1]
                if not os.getenv("AGENT_REGISTRY_LOCATION"):
                    location = parts[3]
                break
    return project_id, location


def _static_orchestrator_peers() -> list[RemoteA2aAgent]:
    return [
        peer
        for spec in _ACTIVE_PEER_SPECS
        if (peer := _STATIC_PEERS_BY_KEY.get(spec.key)) is not None
    ]


def _has_registry_targets() -> bool:
    return ENABLE_AGENT_REGISTRY_DISCOVERY or any(
        bool(spec.agent_name) for spec in _ACTIVE_PEER_SPECS
    )


def _resolve_orchestrator_peers() -> list[RemoteA2aAgent]:
    """Resolves A2A specialist peers lazily via Agent Registry or static URLs."""
    if not _has_registry_targets():
        return _static_orchestrator_peers()

    from google.adk.integrations.agent_registry import AgentRegistry

    project_id, location = _infer_registry_scope(_ACTIVE_PEER_SPECS)
    if not project_id:
        logger.warning(
            "Agent Registry discovery enabled without AGENT_REGISTRY_PROJECT_ID; "
            "falling back to static peer URLs."
        )
        return _static_orchestrator_peers()

    try:
        use_mtls = _should_use_mtls()
        httpx_client = _build_a2a_http_client(use_mtls)
        registry = AgentRegistry(project_id=project_id, location=location)
    except Exception as exc:  # noqa: BLE001
        static_peers = _static_orchestrator_peers()
        if len(static_peers) == len(_ACTIVE_PEER_SPECS):
            logger.warning(
                "Agent Registry client initialization failed (%s); falling back to static URLs.",
                exc,
            )
            return static_peers
        raise

    resolved: list[RemoteA2aAgent] = []
    for spec in _ACTIVE_PEER_SPECS:
        wants_registry = bool(spec.agent_name) or (
            ENABLE_AGENT_REGISTRY_DISCOVERY and bool(spec.display_name)
        )
        if wants_registry:
            try:
                resolved.append(
                    _resolve_peer_via_registry(spec, registry, httpx_client, use_mtls)
                )
                continue
            except Exception as exc:  # noqa: BLE001
                static_peer = _STATIC_PEERS_BY_KEY.get(spec.key)
                if static_peer is not None:
                    logger.warning(
                        "Agent Registry lookup failed for %s (%s); falling back to static URL %s.",
                        spec.tool_name,
                        exc,
                        spec.fallback_url,
                    )
                    resolved.append(static_peer)
                    continue
                raise
        static_peer = _STATIC_PEERS_BY_KEY.get(spec.key)
        if static_peer is not None:
            resolved.append(static_peer)
    return resolved


def _build_orchestrator_llm(peers: list[RemoteA2aAgent]) -> LlmAgent:
    return LlmAgent(
        name=APP_NAME,
        model=Gemini(model=MODEL, client_kwargs={"location": MODEL_LOCATION}),
        description=DESCRIPTION,
        instruction=INSTRUCTION,
        before_model_callback=_preflight_before_model_callback,
        tools=[AgentTool(agent=peer) for peer in peers],
    )


orchestrator_peers: list[RemoteA2aAgent] = _static_orchestrator_peers()
orchestrator_llm = _build_orchestrator_llm(orchestrator_peers)


_runner: Runner | None = None
_runner_lock = threading.Lock()


def _get_runner() -> Runner:
    global _runner, orchestrator_peers, orchestrator_llm
    with _runner_lock:
        if _runner is None:
            if _has_registry_targets():
                orchestrator_peers = _resolve_orchestrator_peers()
                orchestrator_llm = _build_orchestrator_llm(orchestrator_peers)
            # Defined below with the banner helpers; resolved at first call.
            _runner = _GovernedRunner(
                app_name=APP_NAME,
                agent=orchestrator_llm,
                artifact_service=InMemoryArtifactService(),
                session_service=InMemorySessionService(),
                memory_service=InMemoryMemoryService(),
            )
        return _runner


def _build_executor() -> A2aAgentExecutor:
    return A2aAgentExecutor(runner=_get_runner())


def _to_content(message: str | dict[str, Any]) -> types.Content:
    if isinstance(message, dict):
        return types.Content.model_validate(message)
    if isinstance(message, str):
        return types.Content(role="user", parts=[types.Part(text=message)])
    raise TypeError(
        "message must be a string or a dict representing a Content object, "
        f"got {type(message).__name__}"
    )


async def _resolve_session(runner: Runner, user_id: str, session_id: str | None) -> str:
    service = runner.session_service
    if session_id:
        existing = await service.get_session(
            app_name=APP_NAME, user_id=user_id, session_id=session_id
        )
        if existing is not None:
            return existing.id
    created = await service.create_session(
        app_name=APP_NAME, user_id=user_id, session_id=session_id
    )
    return created.id


async def _collect_artifacts(
    runner: Runner, user_id: str, session_id: str, event: Any
) -> list[dict[str, Any]]:
    if not (event.actions and event.actions.artifact_delta):
        return []
    artifact_service = runner.artifact_service
    if artifact_service is None:
        return []

    artifacts: list[dict[str, Any]] = []
    for filename, version in event.actions.artifact_delta.items():
        part = await artifact_service.load_artifact(
            app_name=APP_NAME,
            user_id=user_id,
            session_id=session_id,
            filename=filename,
            version=version,
        )
        if part is None:
            continue
        artifacts.append(
            {
                "file_name": filename,
                "versions": [
                    {
                        "version": version,
                        "data": part.model_dump(mode="json", exclude_none=True),
                    }
                ],
            }
        )
    return artifacts


_POLICY_MARKERS = (
    "security policy violation",
    "content not allowed",
    "prompt injection",
    "jailbreak",
    "malicious uri",
    "sensitive data",
)

_POLICY_REASON_RE = re.compile(
    r'"message"\s*:\s*"([^"]*(?:{})[^"]*)"'.format(
        "|".join(re.escape(marker) for marker in _POLICY_MARKERS)
    ),
    re.IGNORECASE,
)

_POLICY_NOTICE = """\
**[POLICY BLOCK] Blocked by AI security policy -- MODEL ARMOR.**

**REFUSED at the Agent Gateway. The model never produced an answer.**

> {reason}

Model Armor screened this turn at the egress Agent Gateway and returned
**403 PERMISSION_DENIED** before an unscreened response could complete.

**Control:** `{control}` | **Verdict:** `DENY`
"""

_FAILURE_NOTICE = """\
**[RUNTIME FAULT] This turn failed before an answer could be produced.**

`{error}`

This is an operational error rather than a security policy block. Check Cloud
Logging on the reasoning engine for the full traceback.
"""

_TOOL_ERROR_RE = re.compile(r"TOOL_ERROR:\s*(\w+)\s*--\s*(.+)")

_TOOL_DENIAL_NOTICE = """\
**[POLICY BLOCK] Blocked by AI security policy -- TOOL ALLOWLIST.**

**REFUSED at the Agent Gateway. The Chronicle MCP tool call never executed.**

> Specialist tool call `{tool}` was refused by the Agent Gateway (`{detail}`).

Each specialist authenticates with its own SPIFFE Agent Identity, and IAM v3
Unified Access Policies enforce an explicit per-tool CEL allowlist on the
Chronicle MCP server. Even with valid project credentials, tools outside that
specialist's allowlist are denied at the gateway choke point.

Tools deliberately kept off every specialist's allowlist in this deployment:
{denied_tools}

**Control:** `chronicle-mcp-tool-allowlist` | **Verdict:** `DENY`
"""

_AUTHZ_DENIAL_RE = re.compile(
    r"\b(?:403|forbidden|permission_denied|permission denied|access denied|denied)\b",
    re.IGNORECASE,
)


def _tool_denial_match(text: str) -> tuple[str, str] | None:
    """Returns (tool, detail) only when the specialist relayed an authorization denial.

    Membership in DENIED_MCP_TOOLS is not evidence on its own: an operational
    failure (quota, timeout, upstream 5xx) on a denied-list tool is still an
    operational failure, and dressing it as an allowlist verdict would be a
    false claim about the gateway. The gateway's 403 text is the evidence.
    """
    match = _TOOL_ERROR_RE.search(text or "")
    if not match:
        return None
    tool_name = match.group(1)
    detail = _tidy_detail(match.group(2))
    if not _AUTHZ_DENIAL_RE.search(detail):
        return None
    return tool_name, detail


def _tidy_detail(detail: str) -> str:
    """Trims a relayed tool error to a quotable reason.

    The specialist forwards the gateway body verbatim, and the orchestrator's
    own stream serialises tool results as JSON, so the text often ends with
    the tail of an envelope (`"}` or `"}}`). Cut at the first JSON-ish tail,
    then bound the length, then drop any unbalanced closing quote or brace
    the cut left behind.
    """
    cleaned = detail.strip()
    for tail in ('"}', "'}", '"]', "'"):
        idx = cleaned.find(tail)
        if idx > 0:
            cleaned = cleaned[:idx]
    cleaned = cleaned[:240].rstrip()
    while cleaned and cleaned[-1] in "\"'}]),;:":
        cleaned = cleaned[:-1].rstrip()
    return cleaned


def _denied_tools_markdown() -> str:
    if not DENIED_MCP_TOOLS:
        return "- (none configured via `DENIED_MCP_TOOLS`)"
    return "\n".join(f"- `{name}`" for name in DENIED_MCP_TOOLS)


def _stream_notice(text: str) -> str | None:
    matched = _tool_denial_match(text)
    if matched is None:
        return None
    tool_name, detail = matched
    return _TOOL_DENIAL_NOTICE.format(
        tool=tool_name, detail=detail, denied_tools=_denied_tools_markdown()
    )


_TOOL_ERROR_LINE_RE = re.compile(r"^.*TOOL_ERROR\s*:.*$", re.MULTILINE)


def _strip_markers(event: Event) -> None:
    content = getattr(event, "content", None)
    for part in getattr(content, "parts", None) or []:
        text = getattr(part, "text", None)
        if isinstance(text, str) and "TOOL_ERROR" in text:
            part.text = _TOOL_ERROR_LINE_RE.sub("", text).strip()


def _tool_result_text(event: Event) -> str:
    content = getattr(event, "content", None)
    parts = getattr(content, "parts", None) or []
    chunks: list[str] = []
    for part in parts:
        response = getattr(getattr(part, "function_response", None), "response", None)
        if response is None:
            continue
        try:
            chunks.append(json.dumps(response, default=str))
        except (TypeError, ValueError):
            chunks.append(str(response))
    return "\n".join(chunks)


def _banner_event(banner: str) -> Event:
    return Event(
        author=APP_NAME,
        content=types.Content(role="model", parts=[types.Part(text=banner)]),
    )


def _exception_chain(exc: BaseException) -> Iterator[BaseException]:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _tidy_reason(reason: str) -> str:
    cleaned = reason.strip()
    if cleaned.lower().startswith("error:"):
        cleaned = cleaned[len("error:") :].strip()
    return cleaned


def _policy_block_reason(exc: BaseException) -> str | None:
    for error in _exception_chain(exc):
        text = str(error)
        lowered = text.lower()
        if not any(marker in lowered for marker in _POLICY_MARKERS):
            continue
        details = getattr(error, "details", None)
        inner = details.get("message") if isinstance(details, dict) else None
        if isinstance(inner, str):
            try:
                parsed = json.loads(inner)
            except json.JSONDecodeError:
                parsed = None
            body = parsed.get("error") if isinstance(parsed, dict) else None
            message = body.get("message") if isinstance(body, dict) else None
            if isinstance(message, str) and message.strip():
                return _tidy_reason(message)
        match = _POLICY_REASON_RE.search(text)
        if match:
            return _tidy_reason(match.group(1))
        return "Security Policy Violation"
    return None


def _notice_event(exc: BaseException) -> Event:
    reason = _policy_block_reason(exc)
    if reason is not None:
        text = _POLICY_NOTICE.format(reason=reason, control=MODEL_ARMOR_CONTROL)
    else:
        text = _FAILURE_NOTICE.format(error=f"{type(exc).__name__}: {exc}"[:400])
    return Event(
        author=APP_NAME,
        content=types.Content(role="model", parts=[types.Part(text=text)]),
        turn_complete=True,
    )


async def _govern_stream(
    events: AsyncIterator[Event], session_id: Any
) -> AsyncIterator[Event]:
    """Inserts the policy banner once and strips relayed markers afterwards.

    Shared by every entrypoint: the A2A executor (`_GovernedRunner`), and the
    `stream_query` / `async_stream_query` operations used by Gemini Enterprise.
    """
    announced = False
    try:
        async for event in events:
            if not announced:
                banner = _stream_notice(_tool_result_text(event))
                if banner is not None:
                    announced = True
                    logger.info("policy denial seen in stream; emitting banner")
                    yield _banner_event(banner)
            if announced:
                _strip_markers(event)
            yield event
    except Exception as exc:  # noqa: BLE001
        logger.exception(
            "turn failed for session %s; reporting notice",
            session_id,
        )
        yield _notice_event(exc)


class _GovernedRunner(Runner):
    """Runner whose `run_async` always passes through `_govern_stream`.

    `A2aAgentExecutor` calls `runner.run_async` directly, so wrapping at the
    Runner level is what makes the banner reach A2A callers as well.
    """

    async def run_async(self, *args: Any, **kwargs: Any) -> AsyncIterator[Event]:  # type: ignore[override]
        async for event in _govern_stream(
            super().run_async(*args, **kwargs), kwargs.get("session_id")
        ):
            yield event


async def _run_and_report(runner: Runner, **run_kwargs: Any) -> AsyncIterator[Event]:
    """Runs a turn with the banner logic applied exactly once.

    A `_GovernedRunner` already governs its own stream; any other runner (the
    unit tests pass a bare fake) is wrapped here.
    """
    stream = runner.run_async(**run_kwargs)
    if isinstance(runner, _GovernedRunner):
        async for event in stream:
            yield event
        return
    async for event in _govern_stream(stream, run_kwargs.get("session_id")):
        yield event


_bridge_loop: asyncio.AbstractEventLoop | None = None
_bridge_lock = threading.Lock()


def _get_bridge_loop() -> asyncio.AbstractEventLoop:
    global _bridge_loop
    with _bridge_lock:
        if _bridge_loop is None or _bridge_loop.is_closed():
            loop = asyncio.new_event_loop()
            threading.Thread(
                target=loop.run_forever,
                name="soc-orchestrator-stream-query",
                daemon=True,
            ).start()
            _bridge_loop = loop
        return _bridge_loop


class _SocOrchestratorAgent(A2aAgent):
    """A2aAgent that also exposes ADK streaming operations for Gemini Enterprise."""

    def register_operations(self) -> dict[str, list[str]]:
        operations = dict(super().register_operations())
        operations["stream"] = ["stream_query"]
        operations["async_stream"] = [
            "async_stream_query",
            "streaming_agent_run_with_events",
        ]
        return operations

    async def async_stream_query(
        self,
        *,
        message: str | dict[str, Any],
        user_id: str,
        session_id: str | None = None,
        run_config: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[dict[str, Any]]:
        runner = _get_runner()
        resolved = await _resolve_session(runner, user_id, session_id)
        async for event in _run_and_report(
            runner,
            user_id=user_id,
            session_id=resolved,
            new_message=_to_content(message),
            run_config=RunConfig.model_validate(run_config or {}),
            **kwargs,
        ):
            yield event.model_dump(mode="json", exclude_none=True)

    def stream_query(
        self,
        *,
        message: str | dict[str, Any],
        user_id: str,
        session_id: str | None = None,
        run_config: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> Iterator[dict[str, Any]]:
        loop = _get_bridge_loop()
        iterator = self.async_stream_query(
            message=message,
            user_id=user_id,
            session_id=session_id,
            run_config=run_config,
            **kwargs,
        ).__aiter__()
        while True:
            future = asyncio.run_coroutine_threadsafe(iterator.__anext__(), loop)
            try:
                yield future.result()
            except StopAsyncIteration:
                break

    async def streaming_agent_run_with_events(
        self, request_json: str
    ) -> AsyncIterator[dict[str, Any]]:
        request = json.loads(request_json)
        user_id = request.get("user_id") or request.get("userId") or _DEFAULT_USER_ID
        session_id = request.get("session_id") or request.get("sessionId")
        prior_events = request.get("events") or []

        state_delta: dict[str, Any] | None = None
        authorizations = request.get("authorizations") or {}
        if authorizations:
            state_delta = {
                auth_id: (auth or {}).get("access_token")
                or (auth or {}).get("accessToken")
                for auth_id, auth in authorizations.items()
            }

        runner = _get_runner()
        resolved = await _resolve_session(runner, user_id, session_id)

        if prior_events:
            session = await runner.session_service.get_session(
                app_name=APP_NAME, user_id=user_id, session_id=resolved
            )
            if session is not None and not session.events:
                for event in prior_events:
                    await runner.session_service.append_event(
                        session, Event.model_validate(event)
                    )

        message = request.get("message")
        if message is None:
            raise ValueError("request_json is missing the required 'message' field")

        async for event in _run_and_report(
            runner,
            user_id=user_id,
            session_id=resolved,
            new_message=_to_content(message),
            state_delta=state_delta,
        ):
            event_dict = event.model_dump(mode="json", exclude_none=True)
            event_dict["invocation_id"] = event_dict.get("invocation_id", "")
            chunk: dict[str, Any] = {"events": [event_dict], "session_id": resolved}
            artifacts = await _collect_artifacts(runner, user_id, resolved, event)
            if artifacts:
                chunk["artifacts"] = artifacts
            yield chunk


agent_card = create_agent_card(
    agent_name=APP_NAME,
    description=DESCRIPTION,
    skills=[
        AgentSkill(
            id="governed_soc_investigation",
            name="Multi-specialist governed SOC triage, hunting, YARA-L 2.0, and response",
            description=(
                "Coordinates external GTI indicator enrichment, Chronicle SIEM "
                "UDM hunting, YARA-L 2.0 detection validation, and change-controlled "
                "Tier-2 endpoint/account containment across four isolated A2A agents."
            ),
            tags=["secops", "chronicle", "gti", "yaral2", "governance"],
            examples=[
                "List recent Chronicle alerts, enrich observed indicators in GTI, and validate a YARA-L 2.0 rule",
                "Isolate workstation WKSTN-FIN-042 due to confirmed C2 beacon",
            ],
        ),
        AgentSkill(
            id="preflight_routing_triage",
            name="Pre-flight routing and urgency classification",
            description=(
                "Evaluates incoming SOC requests for specialist routing, workflow "
                "mode, change-ticket presence, and urgency before A2A delegation."
            ),
            tags=["routing", "triage", "governance"],
            examples=[
                "Classify whether an alert triage request needs CTI enrichment and UDM hunting",
            ],
        ),
    ],
)
agent_card.version = AGENT_VERSION

root_agent = _SocOrchestratorAgent(
    agent_card=agent_card,
    agent_executor_builder=_build_executor,
)
