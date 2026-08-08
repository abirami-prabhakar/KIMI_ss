from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from kimi.domain import Confidence, Evidence, EvidenceKind, Finding, Severity
from kimi.services.repository import iter_repository_files


@dataclass(frozen=True, slots=True)
class ReviewRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    remediation: str
    description: str


RULES = (
    ReviewRule(
        "secret-private-key",
        "Private key material committed",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        "Remove the key, rotate it immediately, and use a managed secret store.",
        "Private-key material appears in source control.",
    ),
    ReviewRule(
        "secret-generic-token",
        "Potential hardcoded credential",
        re.compile(r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
        Severity.HIGH,
        "Move credentials to a secret manager and rotate exposed values.",
        "A credential-like value is directly assigned in source code.",
    ),
    ReviewRule(
        "python-shell-true",
        "Shell command execution enabled",
        re.compile(r"subprocess\.(?:run|Popen|call)\([^\n]*shell\s*=\s*True"),
        Severity.HIGH,
        "Pass an argument list without shell=True and validate all external input.",
        "Shell execution can enable command injection when input is not strictly controlled.",
    ),
    ReviewRule(
        "dynamic-eval",
        "Dynamic code evaluation",
        re.compile(r"\beval\s*\("),
        Severity.HIGH,
        "Replace dynamic execution with a constrained parser or explicit dispatch table.",
        "Dynamic evaluation may execute attacker-controlled input.",
    ),
    ReviewRule(
        "sql-string-construction",
        "Potential SQL injection",
        re.compile(r"(?i)(?:execute|query)\s*\(\s*(?:f[\"']|[\"'][^\n]*(?:%s|\{))"),
        Severity.HIGH,
        "Use parameterized queries and keep values separate from SQL syntax.",
        "SQL appears to be constructed through interpolation.",
    ),
    ReviewRule(
        "javascript-child-process",
        "Potential command injection",
        re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`|[^\n]*\+)"),
        Severity.HIGH,
        "Use spawn/execFile with a fixed executable and validated argument list.",
        "A shell command appears to be dynamically constructed.",
    ),
)


TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".rb",
    ".cs",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".env",
}


class StaticCodeSecurityReviewer:
    """Deterministic evidence-first rules; this class does not claim AI analysis.

    Python files receive additional AST and bounded intraprocedural data-flow
    analysis.  The analysis is deliberately conservative and is not a substitute
    for a whole-program call graph or a dedicated SAST engine.
    """

    max_file_size = 2_000_000

    def review(self, root: Path, changed_files: list[str] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        paths = self._paths(root, changed_files or [])
        for path in paths:
            try:
                if path.stat().st_size > self.max_file_size:
                    continue
                content = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            relative = path.relative_to(root).as_posix()
            for line_number, line in enumerate(content.splitlines(), 1):
                for rule in RULES:
                    match = rule.pattern.search(line)
                    if not match:
                        continue
                    redacted = line.strip()
                    if "secret" in rule.rule_id or "key" in rule.rule_id:
                        redacted = "[credential-like value redacted]"
                    findings.append(
                        Finding(
                            category="code_security",
                            title=rule.title,
                            description=rule.description,
                            severity=rule.severity,
                            confidence=Confidence.MEDIUM,
                            file_path=relative,
                            line=line_number,
                            remediation=rule.remediation,
                            evidence=[
                                Evidence(
                                    kind=EvidenceKind.OBSERVED,
                                    source=f"builtin-rule:{rule.rule_id}",
                                    summary=f"Pattern matched at {relative}:{line_number}",
                                    confidence=Confidence.MEDIUM,
                                    details={"redacted_excerpt": redacted[:180]},
                                )
                            ],
                        )
                    )
            if path.suffix.lower() == ".py":
                findings.extend(PythonSemanticReviewer().review(relative, content))
        return self._deduplicate(findings)

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        """Prefer semantic evidence when a regex and AST identify the same sink."""
        unique: dict[tuple[str, str | None, int | None], Finding] = {}
        for finding in findings:
            key = (finding.title, finding.file_path, finding.line)
            existing = unique.get(key)
            if existing is None or finding.confidence is Confidence.HIGH:
                unique[key] = finding
        return list(unique.values())

    def _paths(self, root: Path, changed_files: list[str]) -> list[Path]:
        if changed_files:
            resolved: list[Path] = []
            for item in changed_files:
                candidate = (root / item).resolve()
                try:
                    candidate.relative_to(root)
                except ValueError:
                    continue
                if candidate.is_file():
                    resolved.append(candidate)
            return resolved
        return [
            path
            for path in iter_repository_files(root)
            if path.is_file()
            and (path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(".env"))
        ]


class PythonSemanticReviewer:
    """Recognize Python sinks and simple within-scope taint propagation."""

    shell_functions = {"run", "popen", "call", "check_call", "check_output"}
    request_roots = {"request", "flask_request"}

    def review(self, relative: str, content: str) -> list[Finding]:
        try:
            tree = ast.parse(content, filename=relative)
        except SyntaxError:
            return []

        findings = self._structural_findings(relative, tree)
        findings.extend(self._scope_taint_findings(relative, tree.body, set()))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                parameters = {
                    argument.arg
                    for argument in (
                        [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
                    )
                }
                if node.args.vararg:
                    parameters.add(node.args.vararg.arg)
                if node.args.kwarg:
                    parameters.add(node.args.kwarg.arg)
                findings.extend(
                    self._scope_taint_findings(relative, node.body, parameters)
                )
        return findings

    def _structural_findings(self, relative: str, tree: ast.AST) -> list[Finding]:
        findings: list[Finding] = []
        dynamic_names = self._dynamic_assignments(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call_name = self._call_name(node.func)
            leaf = call_name.rsplit(".", 1)[-1].lower()
            if leaf in self.shell_functions and self._keyword_true(node, "shell"):
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-ast:shell-true",
                        "Shell command execution enabled",
                        "A Python subprocess call explicitly enables shell execution.",
                        "Pass an argument list without shell=True and validate all external input.",
                        {"sink": call_name, "shell": True},
                    )
                )
            if call_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-ast:dynamic-execution",
                        "Dynamic code evaluation",
                        "Python code invokes a dynamic evaluation or execution sink.",
                        "Replace dynamic execution with a constrained parser or "
                        "explicit dispatch table.",
                        {"sink": call_name},
                    )
                )
            if (
                leaf in {"execute", "executemany"}
                and node.args
                and self._is_dynamic(node.args[0], dynamic_names)
            ):
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-ast:dynamic-sql",
                        "Potential SQL injection",
                        "The SQL statement is constructed dynamically before execution.",
                        "Use parameterized queries and keep values separate from SQL syntax.",
                        {
                            "sink": call_name,
                            "expression_type": type(node.args[0]).__name__,
                        },
                    )
                )
        return findings

    def _scope_taint_findings(
        self, relative: str, body: list[ast.stmt], initial_taint: set[str]
    ) -> list[Finding]:
        nodes = list(self._walk_scope(body))
        tainted = set(initial_taint)
        sources: dict[str, str] = {name: "function parameter" for name in initial_taint}

        # Assignments can refer to values declared later in the traversal (for
        # example across branches), so iterate to a small fixed point.
        for _ in range(max(1, len(nodes))):
            changed = False
            for node in nodes:
                value: ast.AST | None = None
                targets: list[ast.AST] = []
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                elif isinstance(node, ast.NamedExpr):
                    value = node.value
                    targets = [node.target]
                if value is None:
                    continue
                source = self._taint_source(value, tainted, sources)
                if source is None:
                    continue
                for target in targets:
                    for name in self._target_names(target):
                        if name not in tainted:
                            tainted.add(name)
                            sources[name] = source
                            changed = True
            if not changed:
                break

        findings: list[Finding] = []
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            call_name = self._call_name(node.func)
            leaf = call_name.rsplit(".", 1)[-1].lower()
            argument = node.args[0] if node.args else None
            source = self._taint_source(argument, tainted, sources) if argument else None
            if source is None:
                continue
            is_shell_sink = call_name == "os.system" or (
                leaf in self.shell_functions and self._keyword_true(node, "shell")
            )
            if is_shell_sink:
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-dataflow:command-injection",
                        "Tainted data reaches shell command",
                        "External or caller-controlled data reaches a shell execution "
                        "sink within the same scope.",
                        "Avoid a shell, pass fixed argument arrays, and allowlist any "
                        "variable values.",
                        {"sink": call_name, "taint_source": source},
                    )
                )
            if leaf in {"execute", "executemany"}:
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-dataflow:sql-injection",
                        "Tainted data reaches SQL statement",
                        "External or caller-controlled data reaches the SQL statement "
                        "argument within the same scope.",
                        "Use a constant SQL statement with driver-supported bound parameters.",
                        {"sink": call_name, "taint_source": source},
                    )
                )
            if call_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                findings.append(
                    self._finding(
                        relative,
                        node.lineno,
                        "python-dataflow:dynamic-execution",
                        "Tainted data reaches dynamic execution",
                        "External or caller-controlled data reaches eval or exec within "
                        "the same scope.",
                        "Remove dynamic execution or use a strict parser and an explicit "
                        "allowlist.",
                        {"sink": call_name, "taint_source": source},
                    )
                )
        return findings

    def _dynamic_assignments(self, tree: ast.AST) -> set[str]:
        dynamic: set[str] = set()
        assignments = [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        ]
        for _ in range(max(1, len(assignments))):
            changed = False
            for node in assignments:
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if not self._is_dynamic(value, dynamic):
                    continue
                for target in targets:
                    for name in self._target_names(target):
                        if name not in dynamic:
                            dynamic.add(name)
                            changed = True
            if not changed:
                break
        return dynamic

    @staticmethod
    def _walk_scope(body: list[ast.stmt]):
        nested_scope = (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.Lambda,
        )

        def visit(node: ast.AST):
            yield node
            if isinstance(node, nested_scope):
                return
            for child in ast.iter_child_nodes(node):
                if isinstance(child, nested_scope):
                    continue
                yield from visit(child)

        for statement in body:
            yield from visit(statement)

    def _taint_source(
        self, expression: ast.AST | None, tainted: set[str], sources: dict[str, str]
    ) -> str | None:
        if expression is None:
            return None
        for node in ast.walk(expression):
            if isinstance(node, ast.Name) and node.id in tainted:
                return sources.get(node.id, node.id)
            if isinstance(node, ast.Call) and self._is_input_source(node):
                return self._call_name(node.func)
            if isinstance(node, (ast.Attribute, ast.Subscript)):
                root = self._root_name(node)
                if root in self.request_roots:
                    return f"{root} request data"
        return None

    def _is_input_source(self, node: ast.Call) -> bool:
        name = self._call_name(node.func)
        if name in {"input", "builtins.input"}:
            return True
        root = name.split(".", 1)[0]
        return root in self.request_roots

    @staticmethod
    def _is_dynamic(expression: ast.AST | None, dynamic_names: set[str]) -> bool:
        if expression is None:
            return False
        if isinstance(expression, ast.JoinedStr):
            return True
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, (ast.Add, ast.Mod)):
            return not (
                isinstance(expression.left, ast.Constant)
                and isinstance(expression.right, ast.Constant)
            )
        if (
            isinstance(expression, ast.Call)
            and isinstance(expression.func, ast.Attribute)
            and expression.func.attr in {"format", "format_map"}
        ):
            return True
        return any(
            isinstance(node, ast.Name) and node.id in dynamic_names
            for node in ast.walk(expression)
        )

    @staticmethod
    def _keyword_true(node: ast.Call, name: str) -> bool:
        return any(
            keyword.arg == name
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        )

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = PythonSemanticReviewer._call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return "<dynamic>"

    @staticmethod
    def _root_name(node: ast.AST) -> str | None:
        current = node
        while isinstance(current, (ast.Attribute, ast.Subscript)):
            current = current.value
        return current.id if isinstance(current, ast.Name) else None

    @staticmethod
    def _target_names(node: ast.AST) -> set[str]:
        if isinstance(node, ast.Name):
            return {node.id}
        if isinstance(node, (ast.Tuple, ast.List)):
            names: set[str] = set()
            for element in node.elts:
                names.update(PythonSemanticReviewer._target_names(element))
            return names
        return set()

    @staticmethod
    def _finding(
        relative: str,
        line: int,
        source: str,
        title: str,
        description: str,
        remediation: str,
        details: dict[str, object],
    ) -> Finding:
        return Finding(
            category="code_security",
            title=title,
            description=description,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file_path=relative,
            line=line,
            remediation=remediation,
            evidence=[
                Evidence(
                    kind=EvidenceKind.OBSERVED,
                    source=source,
                    summary=f"Python AST evidence at {relative}:{line}",
                    confidence=Confidence.HIGH,
                    details=details,
                )
            ],
        )


# Compatibility alias for integrations created before the reviewer was named honestly.
AICodeReviewer = StaticCodeSecurityReviewer
