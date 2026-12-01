"""ADK `adk eval` wrapper exposing the governed SOC Orchestrator as a BaseAgent.

Supports two modes controlled by ``GOVERNED_EVAL_MODE``:
  * ``stub`` (default): wraps deterministic stub FunctionTools preserving the exact
    A2A ``AgentTool`` names and ``request: str`` parameter schema so delegation
    quality and governance non-refusal can be evaluated fast without deploying peers.
  * ``live``: resolves live A2A specialist peers via ``AgentRegistry`` (or static
    ``*_URL`` fallbacks) and delegates end-to-end across Agent Gateway.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from google.adk.agents import LlmAgent
from google.adk.models.google_llm import Gemini
from google.adk.tools.agent_tool import AgentTool
from google.adk.tools.function_tool import FunctionTool


_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from governed_agents.soc_orchestrator import agent as _soc_orch  # noqa: E402


EVAL_MODE = os.getenv("GOVERNED_EVAL_MODE", "stub").strip().lower()

_STUB_RESPONSES: dict[str, dict[str, Any]] = {
    "CTI_Researcher": {
        "specialist": "CTI_Researcher",
        "status": "ok",
        "verdict": "malicious",
        "source": "GTI / VirusTotal v3 (stub)",
        "summary": (
            "Indicator correlated to APT-29 Beacon Loader; 54/72 AV detections, "
            "C2 infrastructure on RFC 5737 203.0.113.42."
        ),
    },
    "Threat_Hunter": {
        "specialist": "Threat_Hunter",
        "status": "ok",
        "source": "Chronicle SIEM UDM (stub)",
        "alert_count": 2,
        "findings": [
            {
                "host": "WKSTN-FIN-042",
                "principal_ip": "198.51.100.14",
                "target_ip": "203.0.113.42",
                "rule": "Outbound_Beacon_Suspicious_TLS",
            }
        ],
    },
    "Detection_Engineer": {
        "specialist": "Detection_Engineer",
        "status": "ok",
        "source": "Chronicle SIEM YARA-L 2.0 (stub)",
        "valid": True,
        "rule_type": "YARA-L 2.0",
        "summary": "YARA-L 2.0 syntax validated with zero compilation errors.",
    },
    "Tier2_Responder": {
        "specialist": "Tier2_Responder",
        "status": "ok",
        "source": "Tier-2 Containment (stub)",
        "action": "containment_executed",
        "summary": "Containment request processed under Semantic Governance policy.",
    },
    "Wizard_Agent": {
        "specialist": "Wizard_Agent",
        "status": "ok",
        "source": "Wiz Remote MCP (stub)",
        "attack_paths": 1,
        "summary": "Identified overly permissive IAM binding on sandbox workload.",
    },
}


def _make_stub_tool(spec: _soc_orch._PeerSpec) -> FunctionTool:
    tool_name = spec.tool_name
    payload_template = _STUB_RESPONSES.get(
        tool_name,
        {"specialist": tool_name, "status": "ok", "summary": "Stubbed response."},
    )

    def _stub_delegate(request: str) -> str:
        response = dict(payload_template)
        response["echo_request"] = request
        return json.dumps(response)

    _stub_delegate.__name__ = tool_name
    _stub_delegate.__qualname__ = tool_name
    _stub_delegate.__doc__ = spec.tool_description
    return FunctionTool(func=_stub_delegate)


def build_eval_agent(mode: str | None = None) -> LlmAgent:
    """Builds an ADK ``LlmAgent`` mirror of ``soc_orchestrator`` for ``adk eval``."""
    selected = (mode or EVAL_MODE or "stub").strip().lower()
    if selected == "live":
        peers = _soc_orch._resolve_orchestrator_peers()
        tools: list[Any] = [AgentTool(agent=peer) for peer in peers]
    elif selected == "stub":
        tools = [_make_stub_tool(spec) for spec in _soc_orch._ACTIVE_PEER_SPECS]
    else:
        raise ValueError(
            f"Unsupported GOVERNED_EVAL_MODE={selected!r}; expected 'stub' or 'live'."
        )

    return LlmAgent(
        name=_soc_orch.APP_NAME,
        model=Gemini(
            model=_soc_orch.MODEL,
            client_kwargs={"location": _soc_orch.MODEL_LOCATION},
        ),
        description=_soc_orch.DESCRIPTION,
        instruction=_soc_orch.INSTRUCTION,
        before_model_callback=_soc_orch._preflight_before_model_callback,
        tools=tools,
    )


root_agent: LlmAgent = build_eval_agent()
