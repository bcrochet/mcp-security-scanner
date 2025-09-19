from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import httpx
from httpx_sse import connect_sse

from .models import Finding, Severity
from .spec import SpecCheck
from .security_checks import run_common_mcp_security_checks, _finding


class SSEClientWrapper:
    """Wrapper to make SSE client compatible with MCPClient protocol."""

    def __init__(self, base_url: str, trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False, auth_headers: Optional[Dict[str, str]] = None):
        self.base_url = base_url
        self.trace = trace
        self.verbose = verbose
        self.auth_headers = auth_headers

    def send_recv(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        """Send a JSON-RPC request and return the response using SSE transport."""
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return sse_send_receive(self.base_url, payload, self.trace, self.verbose, self.auth_headers)


def sse_send_receive(base_url: str, payload: Dict[str, Any], trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    sse_url = base_url.rstrip("/") + "/sse"
    with httpx.Client(timeout=5.0, follow_redirects=True, headers=headers or {}) as client:
        with connect_sse(client, method="GET", url=sse_url) as event_source:
            events = event_source.iter_sse()
            post_path = None
            for ev in events:
                if getattr(ev, "event", None) == "endpoint":
                    post_path = ev.data
                    break
            if not post_path:
                return {"error": "no-endpoint", "raw": None}
            if not post_path.startswith("/"):
                post_path = "/" + post_path
            post_url = base_url.rstrip("/") + post_path
            if verbose and trace is not None:
                trace.append({"transport": "sse", "direction": "send", "request": payload, "post_url": post_url})
            req_headers = {"content-type": "application/json"}
            if headers:
                req_headers.update(headers)
            resp = client.post(post_url, content=json.dumps(payload), headers=req_headers)
            resp.raise_for_status()
            for ev in events:
                if getattr(ev, "event", None) == "message":
                    try:
                        data = json.loads(ev.data)
                        if verbose and trace is not None:
                            trace.append({"transport": "sse", "direction": "recv", "data": data})
                        return data
                    except json.JSONDecodeError:
                        if verbose and trace is not None:
                            trace.append({"transport": "sse", "direction": "recv", "raw": ev.data})
                        return {"error": "non-json", "raw": ev.data}
            return {"error": "no-message"}


def run_checks_sse(base_url: str, spec_index: Dict[str, SpecCheck], trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False, auth_headers: Optional[Dict[str, str]] = None) -> List[Finding]:
    findings: List[Finding] = []

    # BASE-01: Initialize
    base = spec_index.get("BASE-01")
    if base:
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"capabilities": {}, "clientInfo": {"name": "mcp-security-scanner", "version": "0.1.0"}},
        }
        resp = sse_send_receive(base_url, init, trace=trace, verbose=verbose, headers=auth_headers)
        ok = isinstance(resp, dict) and "result" in resp and "capabilities" in resp.get("result", {})
        findings.append(_finding(base, ok, json.dumps(resp)))

    # Handle A-01 special case for SSE (checking with/without auth headers)
    a01 = spec_index.get("A-01")
    pre_tools_list = None
    if a01 and auth_headers:
        # Test without auth first
        pre_tools_list = sse_send_receive(base_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, trace=trace, verbose=verbose, headers=None)
        unauth_tools = pre_tools_list.get("result", {}).get("tools", []) if isinstance(pre_tools_list, dict) else []
        findings.append(_finding(a01, passed=(not bool(unauth_tools)), details=json.dumps(pre_tools_list)))

    # Create SSE client wrapper and run common checks
    client = SSEClientWrapper(base_url, trace, verbose, auth_headers)

    # Get tools for shared checks (or reuse if we already have them from A-01)
    tools_list_response = None
    if pre_tools_list is not None:
        # Use the authenticated call for shared checks
        tools_list_response = sse_send_receive(base_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, trace=trace, verbose=verbose, headers=auth_headers)

    findings.extend(run_common_mcp_security_checks(spec_index, client, tools_list_response=tools_list_response))

    return findings
