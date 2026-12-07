# A local stdio server with no network transport and no risky calls, for tests only.
from pathlib import Path

from mcp.server.fastmcp import FastMCP

ROOT = Path("/srv/notes").resolve()
mcp = FastMCP("notes")


@mcp.tool()
def list_notes() -> list[str]:
    return sorted(p.name for p in ROOT.glob("*.md"))


if __name__ == "__main__":
    mcp.run()
