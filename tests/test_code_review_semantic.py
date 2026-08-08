from pathlib import Path

from kimi.services.code_review import StaticCodeSecurityReviewer


def test_python_ast_finds_dynamic_sinks_and_tainted_flows(tmp_path: Path) -> None:
    (tmp_path / "unsafe.py").write_text(
        """
import os
import subprocess

def search(cursor, username):
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cursor.execute(query)

def ping(host):
    command = "ping " + host
    subprocess.run(command, shell=True)

payload = input()
eval(payload)
os.system(payload)
""",
        encoding="utf-8",
    )

    findings = StaticCodeSecurityReviewer().review(tmp_path)
    titles = {finding.title for finding in findings}

    assert "Potential SQL injection" in titles
    assert "Tainted data reaches SQL statement" in titles
    assert "Shell command execution enabled" in titles
    assert "Tainted data reaches shell command" in titles
    assert "Dynamic code evaluation" in titles
    assert "Tainted data reaches dynamic execution" in titles
    assert all(
        finding.evidence[0].source.startswith("python-")
        for finding in findings
        if finding.title in titles - {"Potential hardcoded credential"}
    )


def test_python_ast_does_not_flag_parameterized_sql_or_shell_free_subprocess(
    tmp_path: Path,
) -> None:
    (tmp_path / "safe.py").write_text(
        """
import subprocess

def lookup(cursor, username):
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    subprocess.run(["printf", "%s", username], check=True)
""",
        encoding="utf-8",
    )

    findings = StaticCodeSecurityReviewer().review(tmp_path)

    assert findings == []


def test_python_ast_handles_invalid_python_without_fabricating_evidence(
    tmp_path: Path,
) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")

    assert StaticCodeSecurityReviewer().review(tmp_path) == []


def test_python_ast_handles_annotation_without_value(tmp_path: Path) -> None:
    (tmp_path / "annotated.py").write_text("result: str\n", encoding="utf-8")

    assert StaticCodeSecurityReviewer().review(tmp_path) == []
