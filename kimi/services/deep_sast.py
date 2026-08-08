from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kimi.domain import Confidence, Evidence, EvidenceKind, Finding, Severity
from kimi.services.repository import iter_repository_files

SINKS = {
    "os.system": "command execution",
    "eval": "dynamic execution",
    "exec": "dynamic execution",
    "builtins.eval": "dynamic execution",
    "builtins.exec": "dynamic execution",
}
SHELL_CALLS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}
ENTRYPOINT_DECORATORS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "route",
    "websocket",
}
ENTRYPOINT_NAMES = {"main", "handler", "lambda_handler"}


@dataclass(slots=True)
class CallSite:
    name: str
    line: int
    arguments: list[ast.AST]
    node: ast.Call
    target: str | None = None


@dataclass(slots=True)
class FunctionRecord:
    id: str
    module: str
    name: str
    file_path: str
    line: int
    parameters: list[str]
    node: ast.FunctionDef | ast.AsyncFunctionDef
    entrypoint: bool
    calls: list[CallSite] = field(default_factory=list)


@dataclass(slots=True)
class DeepAnalysisResult:
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    entrypoints: list[str]
    findings: list[Finding]
    warnings: list[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "language": "python",
            "analysis": "bounded_interprocedural",
            "evidence_kind": "inferred",
            "nodes": self.nodes,
            "edges": self.edges,
            "entrypoints": self.entrypoints,
            "findings": self.findings,
            "warnings": self.warnings,
        }


class PythonProjectAnalyzer:
    """Build a bounded Python call graph and propagate taint across local calls.

    This deliberately does not claim whole-language or runtime-complete coverage.
    Dynamic dispatch, reflection, decorators that replace callables, and native
    extension behavior remain unresolved and are reported as limitations.
    """

    max_file_size = 2_000_000
    max_functions = 10_000
    max_states = 50_000

    def analyze(self, root: Path) -> DeepAnalysisResult:
        records: dict[str, FunctionRecord] = {}
        warnings: list[str] = []
        for path in iter_repository_files(root):
            if path.suffix.lower() != ".py":
                continue
            try:
                if path.stat().st_size > self.max_file_size:
                    warnings.append(f"Skipped oversized Python file: {path.relative_to(root)}")
                    continue
                content = path.read_text(encoding="utf-8")
                tree = ast.parse(content, filename=str(path))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            relative = path.relative_to(root).as_posix()
            module = self._module_name(relative)
            self._collect_functions(tree, module, relative, records)
            if len(records) >= self.max_functions:
                warnings.append("Function limit reached; call graph is incomplete.")
                break

        self._resolve_calls(records)
        findings = self._propagate_taint(records, warnings)
        nodes = [
            {
                "id": record.id,
                "file_path": record.file_path,
                "line": record.line,
                "entrypoint": record.entrypoint,
                "parameters": record.parameters,
            }
            for record in sorted(records.values(), key=lambda item: item.id)
        ]
        edges = [
            {
                "caller": record.id,
                "callee": call.target,
                "line": call.line,
                "resolved": call.target is not None,
                "expression": call.name,
            }
            for record in records.values()
            for call in record.calls
        ]
        return DeepAnalysisResult(
            nodes=nodes,
            edges=edges,
            entrypoints=sorted(record.id for record in records.values() if record.entrypoint),
            findings=self._deduplicate(findings),
            warnings=warnings,
        )

    def _collect_functions(
        self,
        tree: ast.Module,
        module: str,
        relative: str,
        records: dict[str, FunctionRecord],
    ) -> None:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            parents = [
                candidate.name
                for candidate in ast.walk(tree)
                if isinstance(candidate, ast.ClassDef) and node in candidate.body
            ]
            qualified = ".".join([module, *parents, node.name])
            parameters = [
                argument.arg
                for argument in [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                ]
                if argument.arg not in {"self", "cls"}
            ]
            decorators = {self._call_name(item).rsplit(".", 1)[-1] for item in node.decorator_list}
            entrypoint = node.name in ENTRYPOINT_NAMES or bool(decorators & ENTRYPOINT_DECORATORS)
            record = FunctionRecord(
                id=qualified,
                module=module,
                name=node.name,
                file_path=relative,
                line=node.lineno,
                parameters=parameters,
                node=node,
                entrypoint=entrypoint,
            )
            record.calls = [
                CallSite(
                    name=self._call_name(call.func),
                    line=call.lineno,
                    arguments=list(call.args),
                    node=call,
                )
                for call in self._walk_function(node)
                if isinstance(call, ast.Call)
            ]
            records[qualified] = record

    @staticmethod
    def _walk_function(node: ast.FunctionDef | ast.AsyncFunctionDef):
        for statement in node.body:
            for child in ast.walk(statement):
                if child is not statement and isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
                ):
                    continue
                yield child

    @staticmethod
    def _resolve_calls(records: dict[str, FunctionRecord]) -> None:
        by_name: dict[str, list[str]] = {}
        for record in records.values():
            by_name.setdefault(record.name, []).append(record.id)
        for record in records.values():
            for call in record.calls:
                leaf = call.name.rsplit(".", 1)[-1]
                same_module = [
                    identifier
                    for identifier in by_name.get(leaf, [])
                    if records[identifier].module == record.module
                ]
                candidates = same_module or by_name.get(leaf, [])
                if len(candidates) == 1:
                    call.target = candidates[0]

    def _propagate_taint(
        self, records: dict[str, FunctionRecord], warnings: list[str]
    ) -> list[Finding]:
        findings: list[Finding] = []
        queue: deque[tuple[str, frozenset[str], tuple[str, ...]]] = deque()
        for record in records.values():
            if record.entrypoint:
                queue.append((record.id, frozenset(record.parameters), (record.id,)))
        seen: set[tuple[str, frozenset[str]]] = set()

        while queue and len(seen) < self.max_states:
            identifier, parameter_taint, path = queue.popleft()
            state = (identifier, parameter_taint)
            if state in seen:
                continue
            seen.add(state)
            record = records[identifier]
            tainted = set(parameter_taint)
            self._expand_local_taint(record.node, tainted)
            for call in record.calls:
                source = self._taint_source(call.arguments, tainted)
                sink = self._sink(call)
                if sink and source:
                    findings.append(self._finding(record, call, sink, source, path))
                if call.target is None or call.target in path:
                    continue
                callee = records[call.target]
                propagated = {
                    callee.parameters[index]
                    for index, argument in enumerate(call.arguments)
                    if index < len(callee.parameters)
                    and self._expression_tainted(argument, tainted)
                }
                if propagated:
                    queue.append((callee.id, frozenset(propagated), (*path, callee.id)))

        if queue:
            warnings.append(
                "Analysis state limit reached; interprocedural data flow is incomplete."
            )
        return findings

    def _expand_local_taint(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, tainted: set[str]
    ) -> None:
        assignments = [
            item
            for item in self._walk_function(node)
            if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        ]
        for _ in range(max(1, len(assignments))):
            changed = False
            for assignment in assignments:
                value = assignment.value
                targets = (
                    assignment.targets
                    if isinstance(assignment, ast.Assign)
                    else [assignment.target]
                )
                if not self._expression_tainted(value, tainted):
                    continue
                for target in targets:
                    for name in self._target_names(target):
                        if name not in tainted:
                            tainted.add(name)
                            changed = True
            if not changed:
                return

    def _taint_source(self, arguments: list[ast.AST], tainted: set[str]) -> str | None:
        for argument in arguments:
            if self._expression_tainted(argument, tainted):
                names = sorted(
                    node.id
                    for node in ast.walk(argument)
                    if isinstance(node, ast.Name) and node.id in tainted
                )
                return names[0] if names else "external request data"
        return None

    def _expression_tainted(self, expression: ast.AST, tainted: set[str]) -> bool:
        for node in ast.walk(expression):
            if isinstance(node, ast.Name) and node.id in tainted:
                return True
            if isinstance(node, ast.Call) and self._call_name(node.func) in {
                "input",
                "builtins.input",
            }:
                return True
            if isinstance(node, (ast.Attribute, ast.Subscript)) and self._root_name(node) in {
                "request",
                "flask_request",
            }:
                return True
        return False

    @staticmethod
    def _sink(call: CallSite) -> str | None:
        if call.name in SINKS:
            return SINKS[call.name]
        if call.name in SHELL_CALLS and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.node.keywords
        ):
            return "command execution"
        return None

    @staticmethod
    def _finding(
        record: FunctionRecord,
        call: CallSite,
        sink: str,
        source: str,
        path: tuple[str, ...],
    ) -> Finding:
        return Finding(
            category="deep_sast",
            title=f"Interprocedural taint reaches {sink}",
            description=(
                "Caller-controlled data can flow through local Python functions into "
                f"a {sink} sink reachable from an application entrypoint."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file_path=record.file_path,
            line=call.line,
            remediation=(
                "Break the tainted flow with strict validation and use a non-shell, "
                "parameterized, or allowlisted API at the sink."
            ),
            evidence=[
                Evidence(
                    kind=EvidenceKind.INFERRED,
                    source="python-project-call-graph",
                    summary=(
                        f"Resolved call path reaches {call.name} at "
                        f"{record.file_path}:{call.line}"
                    ),
                    confidence=Confidence.HIGH,
                    details={
                        "call_path": list(path),
                        "sink": call.name,
                        "tainted_value": source,
                        "analysis": "bounded_interprocedural",
                    },
                )
            ],
        )

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        unique: dict[tuple[str | None, int | None, str], Finding] = {}
        for finding in findings:
            unique[(finding.file_path, finding.line, finding.title)] = finding
        return list(unique.values())

    @staticmethod
    def _module_name(relative: str) -> str:
        path = Path(relative)
        parts = list(path.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts) or "__root__"

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = PythonProjectAnalyzer._call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        if isinstance(node, ast.Call):
            return PythonProjectAnalyzer._call_name(node.func)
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
            return {
                name
                for element in node.elts
                for name in PythonProjectAnalyzer._target_names(element)
            }
        return set()
