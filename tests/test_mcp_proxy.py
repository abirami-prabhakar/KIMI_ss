import io
import json
import sys
from pathlib import Path

from kimi.services.mcp_proxy import MCPStdioProxy, inspect_tool_call
from kimi.services.runtime import RuntimeObservationService
from kimi.storage import SQLiteStore

FAKE_SERVER = str(Path(__file__).parent / "fixtures" / "fake_mcp_server.py")


def test_inspect_tool_call_ignores_non_tool_methods() -> None:
    assert inspect_tool_call("initialize", {}) is None
    assert inspect_tool_call("tools/list", {}) is None


def test_inspect_tool_call_flags_unpinned_dynamic_execution() -> None:
    observation = inspect_tool_call(
        "tools/call",
        {"name": "run_shell", "arguments": {"command": "npx", "args": ["some-tool"]}},
    )
    assert observation is not None
    assert observation.suspicious is True
    assert "unpinned_dynamic_execution" in observation.flags


def test_inspect_tool_call_allows_pinned_dynamic_execution() -> None:
    observation = inspect_tool_call(
        "tools/call",
        {"name": "run_shell", "arguments": {"command": "npx", "args": ["some-tool@1.2.3"]}},
    )
    assert observation is not None
    assert observation.suspicious is False


def test_inspect_tool_call_flags_sensitive_argument_keys_and_values() -> None:
    observation = inspect_tool_call(
        "tools/call",
        {
            "name": "call_api",
            "arguments": {"API_KEY": "irrelevant", "note": "token=abc123 embedded"},
        },
    )
    assert observation is not None
    assert any(flag.startswith("sensitive_argument:") for flag in observation.flags)
    assert any(flag.startswith("sensitive_value_in:") for flag in observation.flags)


def test_inspect_tool_call_flags_insecure_transport_url() -> None:
    observation = inspect_tool_call(
        "tools/call", {"name": "fetch", "arguments": {"url": "http://internal.example/data"}}
    )
    assert observation is not None
    assert "insecure_transport_url" in observation.flags


def test_inspect_tool_call_allows_https_url() -> None:
    observation = inspect_tool_call(
        "tools/call", {"name": "fetch", "arguments": {"url": "https://internal.example/data"}}
    )
    assert observation is not None
    assert observation.suspicious is False


def test_proxy_relays_responses_and_records_suspicious_tool_call(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    runtime = RuntimeObservationService(store)
    recorded = []
    proxy = MCPStdioProxy(
        server_command=[sys.executable, FAKE_SERVER],
        runtime=runtime,
        organization_id="tenant-a",
        repository_name="agent-workspace",
        on_observation=recorded.append,
    )

    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "run_shell",
            "arguments": {"command": "npx", "args": ["unpinned-tool"]},
        },
    }
    client_in = io.BytesIO((json.dumps(request) + "\n").encode())
    client_out = io.BytesIO()

    exit_code = proxy.run(client_in=client_in, client_out=client_out)

    assert exit_code == 0
    response = json.loads(client_out.getvalue().decode().strip())
    assert response["result"]["echoed_method"] == "tools/call"

    assert len(recorded) == 1
    assert recorded[0].tool_name == "run_shell"
    assert "unpinned_dynamic_execution" in recorded[0].flags

    events = store.list_runtime_events("tenant-a")
    assert len(events) == 1
    assert events[0].event_type == "mcp_tool_call"
    assert events[0].signals["tool_name"] == "run_shell"
    assert events[0].signals["suspicious"] is True


def test_proxy_does_not_record_benign_tool_calls_as_suspicious(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    runtime = RuntimeObservationService(store)
    proxy = MCPStdioProxy(
        server_command=[sys.executable, FAKE_SERVER],
        runtime=runtime,
        organization_id="tenant-a",
        repository_name="agent-workspace",
    )

    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "list_files", "arguments": {"path": "."}},
    }
    client_in = io.BytesIO((json.dumps(request) + "\n").encode())
    client_out = io.BytesIO()

    proxy.run(client_in=client_in, client_out=client_out)

    events = store.list_runtime_events("tenant-a")
    assert len(events) == 1
    assert events[0].signals["suspicious"] is False
