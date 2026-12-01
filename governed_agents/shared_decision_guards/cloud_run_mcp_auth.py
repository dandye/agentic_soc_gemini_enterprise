"""Private Cloud Run (*.run.app) OIDC and Agent Registry MCP auth helpers.

Provides unbound OIDC ID-token acquisition (``bind_id_token=False``) and
``AgentRegistry`` MCP toolset construction for private Cloud Run MCP servers
deployed with ``--no-allow-unauthenticated`` (where Agent Identity defaults to
mTLS-bound tokens rejected by standard ``*.run.app`` frontends).
"""

from __future__ import annotations

import logging
import threading
from typing import Any
from urllib.parse import urlparse


logger = logging.getLogger(__name__)
_CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


def extract_audience(url: str) -> str:
    """Derives the OIDC target audience ``<scheme>://<netloc>`` from an MCP URL."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Expected an http/https MCP URL with host/netloc, got {url!r}"
        )
    return f"{parsed.scheme}://{parsed.netloc}"


def fetch_unbound_oidc_token(audience: str, request: Any = None) -> str:
    """Fetches a Google-signed OIDC ID token suitable for private Cloud Run.

    Prefers local user Application Default Credentials when they already carry
    an ``id_token`` (avoiding GCE metadata server fallback on developer
    workstations), and otherwise calls ``google.oauth2.id_token.fetch_id_token``
    with ``bind_id_token=False`` (falling back to the two-argument signature on
    older ``google-auth`` releases).
    """
    import google.auth
    from google.auth.transport.requests import Request as AuthRequest
    from google.oauth2 import id_token

    req = request or AuthRequest()
    try:
        creds, _ = google.auth.default(scopes=[_CLOUD_PLATFORM_SCOPE])
        if not getattr(creds, "valid", False):
            creds.refresh(req)
        user_id_token = getattr(creds, "id_token", None)
        if isinstance(user_id_token, str) and user_id_token.strip():
            return user_id_token.strip()
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "Falling back to fetch_id_token; ADC id_token unavailable: %s", exc
        )

    try:
        token = id_token.fetch_id_token(req, audience, bind_id_token=False)
    except TypeError:
        token = id_token.fetch_id_token(req, audience)

    if not isinstance(token, str) or not token.strip():
        raise RuntimeError(f"Empty OIDC ID token returned for audience {audience!r}")
    return token.strip()


def make_cloud_run_mcp_header_provider(
    target_url: str,
    *,
    project_id: str | None = None,
    forward_oauth: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    """Returns an ADK ``header_provider`` attaching unbound Cloud Run OIDC auth."""
    audience = extract_audience(target_url)
    static_extra = dict(extra_headers or {})
    lock = threading.Lock()
    cached_oauth: dict[str, Any] = {"creds": None, "request": None}

    def _oauth_access_token() -> str | None:
        import google.auth
        from google.auth.transport.requests import Request as AuthRequest

        with lock:
            if cached_oauth["creds"] is None:
                creds, _ = google.auth.default(scopes=[_CLOUD_PLATFORM_SCOPE])
                cached_oauth["creds"] = creds
                cached_oauth["request"] = AuthRequest()
            creds = cached_oauth["creds"]
            req = cached_oauth["request"]
            if not getattr(creds, "valid", False):
                creds.refresh(req)
            token = getattr(creds, "token", None)
            return token.strip() if isinstance(token, str) and token.strip() else None

    def _header_provider(_readonly_context: Any = None) -> dict[str, str]:
        oidc_token = fetch_unbound_oidc_token(audience)
        headers: dict[str, str] = {"Authorization": f"Bearer {oidc_token}"}
        if forward_oauth:
            oauth_token = _oauth_access_token()
            if oauth_token:
                headers["X-Forwarded-Authorization"] = f"Bearer {oauth_token}"
        if project_id:
            headers["X-Goog-User-Project"] = project_id
        if static_extra:
            headers.update(static_extra)
        return headers

    return _header_provider


def build_registry_cloud_run_mcp_toolset(
    project_id: str,
    location: str,
    mcp_server_name: str,
    *,
    forward_oauth: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    """Resolves a registered private Cloud Run MCP server via ``AgentRegistry``.

    Discovers ``interfaces[0]["url"]`` from ``registry.get_mcp_server(...)`` and
    wires an unbound OIDC ``header_provider`` closure into
    ``registry.get_mcp_toolset(mcp_server_name=...)``.
    """
    from google.adk.integrations.agent_registry import AgentRegistry

    delegate_holder: list[Any] = [None]

    def _lazy_header_provider(readonly_context: Any = None) -> dict[str, str]:
        provider = delegate_holder[0]
        if provider is None:
            raise RuntimeError(
                f"Cloud Run MCP audience not initialized for {mcp_server_name!r}"
            )
        return dict(provider(readonly_context))

    registry = AgentRegistry(
        project_id=project_id,
        location=location,
        header_provider=_lazy_header_provider,
    )
    server_info = registry.get_mcp_server(mcp_server_name)
    interfaces = server_info.get("interfaces") or []
    if (
        not interfaces
        or not isinstance(interfaces[0], dict)
        or not interfaces[0].get("url")
    ):
        raise ValueError(
            f"Agent Registry MCP server {mcp_server_name!r} has no interfaces[0].url"
        )
    mcp_url = str(interfaces[0]["url"]).strip()
    delegate_holder[0] = make_cloud_run_mcp_header_provider(
        mcp_url,
        project_id=project_id if forward_oauth else None,
        forward_oauth=forward_oauth,
        extra_headers=extra_headers,
    )
    return registry.get_mcp_toolset(mcp_server_name=mcp_server_name)
