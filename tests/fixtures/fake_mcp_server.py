"""A minimal fake MCP stdio server used only by test_mcp_proxy.py.

Reads newline-delimited JSON-RPC requests from stdin and replies with a
trivial success result for every request, echoing the request id. This is
enough to exercise MCPStdioProxy's relay and inspection logic without needing
a real MCP SDK dependency in the test environment.
"""

import json
import sys

for raw_line in iter(sys.stdin.buffer.readline, b""):
    if not raw_line.strip():
        continue
    try:
        request = json.loads(raw_line)
    except json.JSONDecodeError:
        continue
    response = {
        "jsonrpc": "2.0",
        "id": request.get("id"),
        "result": {"ok": True, "echoed_method": request.get("method")},
    }
    sys.stdout.buffer.write((json.dumps(response) + "\n").encode())
    sys.stdout.buffer.flush()
