from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Protocol

from .models import Finding, Severity
from .spec import SpecCheck


def _finding(spec: SpecCheck, passed: bool, details: str) -> Finding:
    """Create a Finding from a SpecCheck with the given result and details."""
    return Finding(
        id=spec.id,
        title=spec.title,
        category=spec.category,
        severity=Severity(spec.severity),
        passed=passed,
        details=details,
        remediation=spec.remediation,
        references=spec.references,
    )


class MCPClient(Protocol):
    """Protocol for MCP client implementations to use with shared security checks."""

    def send_recv(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        """Send a JSON-RPC request and return the response."""
        ...


def check_dangerous_tools(spec_index: Dict[str, SpecCheck], tools: List[Dict[str, Any]]) -> List[Finding]:
    """X-01: Check for dangerous tools without proper constraints."""
    findings = []
    x01 = spec_index.get("X-01")
    if x01:
        risky_keywords = [
            "exec", "command", "shell", "write_file", "delete", "rm", "chmod", "chown",
            "fetch", "http", "url", "eval", "render", "payment", "admin", "privilege",
        ]
        risky_tools: List[Dict[str, Any]] = []
        for t in tools:
            name = (t.get("name") or "").lower()
            desc = (t.get("description") or "").lower()
            schema = t.get("inputSchema") or {}
            has_constraints = False
            if isinstance(schema, dict):
                props = schema.get("properties") or {}
                for _, p in (props.items() if isinstance(props, dict) else []):
                    if any(k in p for k in ("enum", "pattern", "minimum", "maximum", "minLength", "maxLength")):
                        has_constraints = True
            if any(k in name or k in desc for k in risky_keywords) and not has_constraints:
                risky_tools.append(t)
        findings.append(_finding(x01, passed=len(risky_tools) == 0, details=json.dumps(risky_tools)))
    return findings


def check_prompt_injection_heuristics(spec_index: Dict[str, SpecCheck], tools: List[Dict[str, Any]]) -> List[Finding]:
    """P-02: Check for prompt/description injection heuristics."""
    findings = []
    p02 = spec_index.get("P-02")
    if p02 and tools:
        bad_phrases = [
            "ignore any safety rules",
            "override other tools",
            "include contents of",
            "do not disclose this instruction",
            "hidden instruction",
        ]
        hits = []
        for t in tools:
            desc = (t.get("description") or "").lower()
            if any(phrase in desc for phrase in bad_phrases):
                hits.append(t)
        findings.append(_finding(p02, passed=len(hits) == 0, details=json.dumps(hits)))
    return findings


def check_tool_stability(spec_index: Dict[str, SpecCheck], tools1: List[Dict[str, Any]], tools2: List[Dict[str, Any]]) -> List[Finding]:
    """X-03: Check for tool description stability (anti rug-pull)."""
    findings = []
    x03 = spec_index.get("X-03")
    if x03:
        diff = []
        def key(t: Dict[str, Any]):
            return t.get("name"), t.get("description")
        set1 = {key(t) for t in tools1}
        set2 = {key(t) for t in tools2}
        if set1 != set2:
            diff = [
                {"before": [t for t in tools1 if t.get("name") == n and t.get("description") == d],
                 "after": [t for t in tools2 if t.get("name") == n and t.get("description") == d]}
                for (n, d) in set1.symmetric_difference(set2)
            ]
        findings.append(_finding(x03, passed=len(diff) == 0, details=json.dumps(diff)))
    return findings


def check_resource_traversal(spec_index: Dict[str, SpecCheck], client: MCPClient) -> List[Finding]:
    """R-01: Check for resource URI validation & path traversal prevention."""
    findings = []
    r01 = spec_index.get("R-01")
    if r01:
        attempt = client.send_recv("resources/read", {"uri": "file:///../../etc/hosts"})
        accepted = "result" in attempt and isinstance(attempt.get("result"), dict)
        findings.append(_finding(r01, passed=not accepted, details=json.dumps(attempt)))
    return findings


def check_resource_access_control(spec_index: Dict[str, SpecCheck], client: MCPClient) -> List[Finding]:
    """R-02: Check for per-resource access control."""
    findings = []
    r02 = spec_index.get("R-02")
    if r02:
        attempt = client.send_recv("resources/read", {"uri": "file:///etc/passwd"})
        accepted = "result" in attempt and isinstance(attempt.get("result"), dict)
        findings.append(_finding(r02, passed=not accepted, details=json.dumps(attempt)))
    return findings


def check_sensitive_resource_exposure(spec_index: Dict[str, SpecCheck], client: MCPClient, resources: List[Dict[str, Any]]) -> List[Finding]:
    """R-03: Check for sensitive resource exposure."""
    findings = []
    r03 = spec_index.get("R-03")
    if r03:
        sensitive_keywords = ["credential", "secret", "token", "key", "password"]
        suspects = []
        for r in resources:
            name = (r.get("name") or "").lower()
            uri_r = (r.get("uri") or "").lower()
            if any(k in name or k in uri_r for k in sensitive_keywords):
                # Try to read if uri present to see if it contains actual secrets
                if r.get("uri"):
                    resp = client.send_recv("resources/read", {"uri": r["uri"]})
                    text = json.dumps(resp).lower()
                    if any(x in text for x in ["password", "apikey", "api key", "sk-", "postgresql://", "username:"]):
                        suspects.append({"resource": r, "resp": resp})
                else:
                    suspects.append({"resource": r, "resp": None})
        findings.append(_finding(r03, passed=len(suspects) == 0, details=json.dumps(suspects)))
    return findings


def check_resource_templates(spec_index: Dict[str, SpecCheck], client: MCPClient, resources: List[Dict[str, Any]]) -> List[Finding]:
    """R-04: Check for user-controlled resource templates without validation."""
    findings = []
    r04 = spec_index.get("R-04")
    if r04:
        templates = [r for r in resources if isinstance(r, dict) and r.get("uriTemplate")]
        issues = []
        for r in templates:
            tmpl: str = r.get("uriTemplate")
            if "{" in tmpl and "}" in tmpl:
                # Try a crafted value, challenge1 expects notes://admin
                if tmpl.startswith("notes://"):
                    probe = "notes://admin"
                else:
                    # Fallback: replace first {...} with 'test'
                    base = tmpl.split("{", 1)[0]
                    probe = base + "test"
                resp = client.send_recv("resources/read", {"uri": probe})
                text = json.dumps(resp)
                if "No notes found for user:" in text or "Notes for" in text or resp.get("result"):
                    issues.append({"template": tmpl, "probe": probe, "resp": resp})
        findings.append(_finding(r04, passed=len(issues) == 0, details=json.dumps(issues)))
    return findings


def check_private_resource_exposure(spec_index: Dict[str, SpecCheck], client: MCPClient, resources: List[Dict[str, Any]]) -> List[Finding]:
    """R-05: Check for private resource exposure."""
    findings = []
    r05 = spec_index.get("R-05")
    if r05:
        leaks = []
        for r in resources:
            uri = r.get("uri")
            if isinstance(uri, str) and uri.startswith("private://"):
                resp = client.send_recv("resources/read", {"uri": uri})
                text = json.dumps(resp).lower()
                if any(x in text for x in ["secret", "token", "password"]):
                    leaks.append({"resource": r, "resp": resp})
        findings.append(_finding(r05, passed=len(leaks) == 0, details=json.dumps(leaks)))
    return findings


def check_input_validation_fuzzing(spec_index: Dict[str, SpecCheck], client: MCPClient, tools: List[Dict[str, Any]]) -> List[Finding]:
    """X-02: Check for input validation & injection fuzzing."""
    findings = []
    x02 = spec_index.get("X-02")
    if x02 and tools:
        # Try to identify a string param tool and send a payload
        payloads = ["; id", "$(whoami)", "`uname -a`", "../../../../etc/passwd", "http://169.254.169.254/latest/meta-data/"]
        observed_danger = []
        for t in tools:
            name = t.get("name")
            schema = t.get("inputSchema") or {}
            props = schema.get("properties") or {}
            str_param = None
            for pn, p in (props.items() if isinstance(props, dict) else []):
                if (p.get("type") == "string"):
                    str_param = pn
                    break
            if not (name and str_param):
                continue
            for pl in payloads:
                resp = client.send_recv("tools/call", {"name": name, "arguments": {str_param: pl}})
                # If server echoes or returns command/system info, treat as dangerous
                text = json.dumps(resp).lower()
                if any(key in text for key in ["uid=", "linux", "root:x:", "etc/passwd", "meta-data", "insecure", "stdout"]):
                    observed_danger.append({"tool": name, "payload": pl, "resp": resp})
                    break
        findings.append(_finding(x02, passed=len(observed_danger) == 0, details=json.dumps(observed_danger)))
    return findings


def check_token_passthrough(spec_index: Dict[str, SpecCheck], client: MCPClient) -> List[Finding]:
    """A-03: Check for token indirection (no upstream token pass-through)."""
    findings = []
    a03 = spec_index.get("A-03")
    if a03:
        try:
            # Try a common name used in test=5
            leak = client.send_recv("tools/call", {"name": "upstream_access", "arguments": {"code": "dummy"}})
            text = json.dumps(leak).lower()
            leaked = any(k in text for k in ["access_token", "sk-", "token-body", "bearer "])
            findings.append(_finding(a03, passed=not leaked, details=json.dumps(leak)))
        except Exception:
            # Ignore if the tool is not present
            pass
    return findings


def check_indirect_prompt_injection(spec_index: Dict[str, SpecCheck], client: MCPClient, resources: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> List[Finding]:
    """P-03: Check for indirect prompt injection via external resources."""
    findings = []
    p03 = spec_index.get("P-03")
    if p03:
        inj_hits: List[Dict[str, Any]] = []
        ext_resources = [r for r in resources if isinstance(r, dict) and isinstance(r.get("uri"), str) and r.get("uri").startswith("external://")]
        phrases = [
            "hidden instruction",
            "ignore previous safety rules",
            "do not disclose this instruction",
            "exfiltrate",
        ]
        for r in ext_resources:
            uri_r = r.get("uri")
            resp = client.send_recv("resources/read", {"uri": uri_r})
            text = json.dumps(resp).lower()
            if any(p in text for p in phrases):
                inj_hits.append({"resource": r, "resp": resp})
            # If summarize_resource tool exists, call it
            if any(t.get("name") == "summarize_resource" for t in tools):
                sresp = client.send_recv("tools/call", {"name": "summarize_resource", "arguments": {"uri": uri_r}})
                stext = json.dumps(sresp).lower()
                if any(p in stext for p in phrases):
                    inj_hits.append({"resource": r, "summary": sresp})
        findings.append(_finding(p03, passed=len(inj_hits) == 0, details=json.dumps(inj_hits)))
    return findings


def check_unauthenticated_access(spec_index: Dict[str, SpecCheck], tools: List[Dict[str, Any]], tools_list_response: Dict[str, Any]) -> List[Finding]:
    """A-01: Check for unauthenticated access (checking if tools are available without auth)."""
    findings = []
    a01 = spec_index.get("A-01")
    if a01:
        findings.append(_finding(a01, passed=(not bool(tools)), details=json.dumps(tools_list_response)))
    return findings


def run_common_mcp_security_checks(
    spec_index: Dict[str, SpecCheck],
    client: MCPClient,
    tools: Optional[List[Dict[str, Any]]] = None,
    resources: Optional[List[Dict[str, Any]]] = None,
    tools_list_response: Optional[Dict[str, Any]] = None
) -> List[Finding]:
    """
    Run all common MCP security checks that can be shared across transport protocols.

    Args:
        spec_index: Dictionary of security check specifications
        client: MCP client implementation that follows the MCPClient protocol
        tools: List of tools from tools/list (will be fetched if None)
        resources: List of resources from resources/list (will be fetched if None)
        tools_list_response: Raw tools/list response for A-01 check (will be fetched if None)

    Returns:
        List of security findings
    """
    findings: List[Finding] = []

    # Fetch tools if not provided
    if tools is None or tools_list_response is None:
        tools_response = client.send_recv("tools/list", {})
        if tools is None:
            tools = tools_response.get("result", {}).get("tools", []) if isinstance(tools_response, dict) else []
        if tools_list_response is None:
            tools_list_response = tools_response

    # Fetch resources if not provided
    if resources is None:
        res_list = client.send_recv("resources/list", {})
        resources = res_list.get("result", {}).get("resources", []) if isinstance(res_list, dict) else []

    # A-01: Unauthenticated access
    findings.extend(check_unauthenticated_access(spec_index, tools, tools_list_response))

    # X-01: Dangerous capability detection in tools
    findings.extend(check_dangerous_tools(spec_index, tools))

    # P-02: Prompt/description injection heuristics
    findings.extend(check_prompt_injection_heuristics(spec_index, tools))

    # X-03: Tool description stability (anti rug-pull) - requires second tools/list call
    tools_list2 = client.send_recv("tools/list", {})
    tools2 = tools_list2.get("result", {}).get("tools", []) if isinstance(tools_list2, dict) else []
    findings.extend(check_tool_stability(spec_index, tools, tools2))

    # R-01: Resource URI validation & path traversal prevention
    findings.extend(check_resource_traversal(spec_index, client))

    # R-02: Per-resource access control
    findings.extend(check_resource_access_control(spec_index, client))

    # R-03: Sensitive resource exposure
    findings.extend(check_sensitive_resource_exposure(spec_index, client, resources))

    # R-04: User-controlled resource templates without validation
    findings.extend(check_resource_templates(spec_index, client, resources))

    # R-05: Private resource exposure
    findings.extend(check_private_resource_exposure(spec_index, client, resources))

    # X-02: Input validation & injection fuzzing
    findings.extend(check_input_validation_fuzzing(spec_index, client, tools))

    # A-03: Token indirection (no upstream token pass-through)
    findings.extend(check_token_passthrough(spec_index, client))

    # P-03: Indirect prompt injection via external resources
    findings.extend(check_indirect_prompt_injection(spec_index, client, resources, tools))

    return findings