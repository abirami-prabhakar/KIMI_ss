from pathlib import Path

from kimi.services.deep_sast import PythonProjectAnalyzer


def test_project_call_graph_propagates_taint_across_functions(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """
import os
from fastapi import FastAPI

app = FastAPI()

@app.get("/run")
def run(command: str):
    dispatch(command)

def dispatch(value: str):
    execute(value)

def execute(payload: str):
    os.system(payload)
""",
        encoding="utf-8",
    )

    result = PythonProjectAnalyzer().analyze(tmp_path)

    assert "app.run" in result.entrypoints
    assert any(edge["callee"] == "app.dispatch" for edge in result.edges)
    assert any(edge["callee"] == "app.execute" for edge in result.edges)
    assert len(result.findings) == 1
    evidence = result.findings[0].evidence[0]
    assert evidence.kind.value == "inferred"
    assert evidence.details["call_path"] == ["app.run", "app.dispatch", "app.execute"]
    assert evidence.details["sink"] == "os.system"


def test_project_call_graph_does_not_invent_unreachable_taint(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text(
        """
import os

def helper():
    os.system("fixed-command")
""",
        encoding="utf-8",
    )

    result = PythonProjectAnalyzer().analyze(tmp_path)

    assert result.findings == []
    assert result.entrypoints == []
