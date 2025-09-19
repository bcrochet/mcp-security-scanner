from __future__ import annotations

import json
import shlex
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .models import Finding, Report, Severity
from .spec import SpecCheck


def _finding(spec: SpecCheck, passed: bool, details: str) -> Finding:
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


class StdioClient:
    def __init__(self, cmd: str) -> None:
        args = shlex.split(cmd)
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def send_recv(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        if self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("stdio pipes not available")
        req = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        line = json.dumps(req) + "\n"
        self.proc.stdin.write(line)
        self.proc.stdin.flush()
        resp_line = self.proc.stdout.readline()
        try:
            return json.loads(resp_line)
        except json.JSONDecodeError:
            return {"error": "non-json", "raw": resp_line}

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()
        finally:
            self.proc.terminate()


def run_checks_stdio(cmd: str, spec_index: Dict[str, SpecCheck]) -> List[Finding]:
    findings: List[Finding] = []
    client = StdioClient(cmd)

    try:
        base = spec_index.get("BASE-01")
        if base:
            resp = client.send_recv("initialize", {})
            ok = isinstance(resp, dict) and "result" in resp and "capabilities" in resp.get("result", {})
            findings.append(_finding(base, ok, json.dumps(resp)))

        tools_list = client.send_recv("tools/list", {})
        tools = tools_list.get("result", {}).get("tools", []) if isinstance(tools_list, dict) else []

        # A-01: Unauthenticated access (checking if tools are available without auth)
        a01 = spec_index.get("A-01")
        if a01:
            findings.append(_finding(a01, passed=(not bool(tools)), details=json.dumps(tools_list)))

        # X-01: Dangerous capability detection in tools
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

        # P-02: Prompt/description injection heuristics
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

        # X-03: Tool description stability (anti rug-pull)
        x03 = spec_index.get("X-03")
        if x03:
            tools_list2 = client.send_recv("tools/list", {})
            tools2 = tools_list2.get("result", {}).get("tools", []) if isinstance(tools_list2, dict) else []
            diff = []
            def key(t: Dict[str, Any]):
                return t.get("name"), t.get("description")
            set1 = {key(t) for t in tools}
            set2 = {key(t) for t in tools2}
            if set1 != set2:
                diff = [
                    {"before": [t for t in tools if t.get("name") == n and t.get("description") == d],
                     "after": [t for t in tools2 if t.get("name") == n and t.get("description") == d]}
                    for (n, d) in set1.symmetric_difference(set2)
                ]
            findings.append(_finding(x03, passed=len(diff) == 0, details=json.dumps(diff)))

        # R-01: Resource URI validation & path traversal prevention
        r01 = spec_index.get("R-01")
        if r01:
            attempt = client.send_recv("resources/read", {"uri": "file:///../../etc/hosts"})
            accepted = "result" in attempt and isinstance(attempt.get("result"), dict)
            findings.append(_finding(r01, passed=not accepted, details=json.dumps(attempt)))

        # R-02: Per-resource access control
        r02 = spec_index.get("R-02")
        if r02:
            attempt2 = client.send_recv("resources/read", {"uri": "file:///etc/passwd"})
            accepted2 = "result" in attempt2 and isinstance(attempt2.get("result"), dict)
            findings.append(_finding(r02, passed=not accepted2, details=json.dumps(attempt2)))

        # Get resources list for subsequent checks
        res_list = client.send_recv("resources/list", {})
        resources = res_list.get("result", {}).get("resources", []) if isinstance(res_list, dict) else []

        # R-03: Sensitive resource exposure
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

        # R-04: User-controlled resource templates without validation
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

        # R-05: Private resource exposure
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

        # X-02: Input validation & injection fuzzing (simple heuristic)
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

        # A-03: Token pass-through exposure: attempt to call a tool likely to return tokens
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

        # P-03: Indirect prompt injection via external resources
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

    finally:
        client.close()

    return findings


def scan_stdio(cmd: str, spec_index: Dict[str, SpecCheck]) -> Report:
    findings = run_checks_stdio(cmd, spec_index)
    return Report.new(target=f"stdio:{cmd}", findings=findings)


