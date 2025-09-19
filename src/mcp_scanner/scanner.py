from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple, Optional

import websockets

from .models import Finding, Report, Severity
from .spec import SpecCheck, load_spec
from .security_checks import run_common_mcp_security_checks, _finding


class WebSocketClientWrapper:
    """Wrapper to make WebSocket client compatible with MCPClient protocol."""

    def __init__(self, ws: websockets.WebSocketClientProtocol, trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False):
        self.ws = ws
        self.trace = trace
        self.verbose = verbose

    def send_recv(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        """Send a JSON-RPC request and return the response using WebSocket transport."""
        return asyncio.get_event_loop().run_until_complete(
            _ws_send_recv(self.ws, method, params, self.trace, self.verbose)
        )


async def _ws_call(uri: str, method: str, params: Dict[str, Any] | None = None, headers: Dict[str, str] | None = None, trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False) -> Tuple[Dict[str, Any], websockets.WebSocketClientProtocol]:
    # websockets client: use defaults; headers unused for now
    websocket = await websockets.connect(uri)
    req = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    if verbose and trace is not None:
        trace.append({"transport": "ws", "direction": "send", "request": req})
    await websocket.send(json.dumps(req))
    raw = await websocket.recv()
    if verbose and trace is not None:
        trace.append({"transport": "ws", "direction": "recv", "raw": raw})
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = {"error": "non-json", "raw": raw}
    return data, websocket


async def _ws_send_recv(ws: websockets.WebSocketClientProtocol, method: str, params: Dict[str, Any] | None = None, trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False) -> Dict[str, Any]:
    req = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    if verbose and trace is not None:
        trace.append({"transport": "ws", "direction": "send", "request": req})
    await ws.send(json.dumps(req))
    raw = await ws.recv()
    if verbose and trace is not None:
        trace.append({"transport": "ws", "direction": "recv", "raw": raw})
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"error": "non-json", "raw": raw}




async def run_checks_ws(uri: str, spec_index: Dict[str, SpecCheck], trace: Optional[List[Dict[str, Any]]] = None, verbose: bool = False) -> List[Finding]:
    findings: List[Finding] = []

    # BASE-01: Fingerprint
    base = spec_index.get("BASE-01")
    if base:
        resp, ws = await _ws_call(uri, "initialize", trace=trace, verbose=verbose)
        ok = isinstance(resp, dict) and "result" in resp and "capabilities" in resp.get("result", {})
        details = json.dumps(resp)
        findings.append(_finding(base, ok, details))
    else:
        ws = None  # type: ignore[assignment]

    if ws is None:
        # Could not initialize; return early with minimal info
        return findings

    # T-02: TLS (ws vs wss) - WebSocket specific check
    t02 = spec_index.get("T-02")
    if t02:
        is_secure = uri.startswith("wss://")
        details = f"scheme={'wss' if is_secure else 'ws'}"
        findings.append(_finding(t02, passed=is_secure, details=details))

    # Create WebSocket client wrapper and run common checks
    client = WebSocketClientWrapper(ws, trace, verbose)
    findings.extend(run_common_mcp_security_checks(spec_index, client))

    await ws.close()

    return findings


def scan_server(uri: str, spec_path: str | None = None, verbose: bool = False, trace: Optional[List[Dict[str, Any]]] = None) -> Report:
    spec_index = load_spec(Path(spec_path)) if spec_path else load_spec()
    findings = asyncio.run(run_checks_ws(uri, spec_index, trace=trace, verbose=verbose))
    return Report.new(target=uri, findings=findings)


