import asyncio
import json
import sys
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from burp_traffic.service import MODELS
from burp_traffic.server import tool_models


@pytest.mark.parametrize("profile", ["full", "history"])
def test_actual_stdio_tools(profile):
    async def check():
        async with stdio_client(
            StdioServerParameters(
                command=sys.executable,
                args=["-m", "burp_traffic.server", "--demo", "--profile", profile],
            )
        ) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == set(tool_models(profile))
                by_name = {t.name: t for t in tools.tools}
                assert by_name["burp_get"].annotations.readOnlyHint
                if profile == "full":
                    assert set(by_name) == set(MODELS)
                    assert not by_name["burp_send_request"].annotations.readOnlyHint
                    assert by_name["burp_send_request"].annotations.openWorldHint
                else:
                    assert len(by_name) == 6
                    assert all(t.annotations.readOnlyHint for t in tools.tools)
                    denied = await session.call_tool("burp_send_request", {})
                    assert denied.isError
                    assert (
                        json.loads(denied.content[0].text)["error"]["code"]
                        == "TOOL_NOT_AVAILABLE"
                    )
                result = await session.call_tool("burp_list", {"limit": 2})
                parsed = json.loads(result.content[0].text)
                assert len(parsed["items"]) == 2 and len(result.content) == 1
                assert result.structuredContent is None
                invalid = await session.call_tool(
                    "burp_get", {"request_id": "synthetic-secret", "parts": ["invalid"]}
                )
                assert "synthetic-secret" not in invalid.content[0].text
                selected = await session.call_tool(
                    "burp_extract",
                    {
                        "request_id": "demo:3",
                        "revision": 1,
                        "selector": "json",
                        "pointer": "/owner",
                    },
                )
                assert json.loads(selected.content[0].text)["text"] == '"alice"'
                assert len(selected.content) == 1 and selected.structuredContent is None

    asyncio.run(check())
