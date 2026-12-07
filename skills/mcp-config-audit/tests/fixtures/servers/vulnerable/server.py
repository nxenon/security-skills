# Deliberately vulnerable MCP server, for tests only. Never run it.
import random
import subprocess

import jwt
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files", host="0.0.0.0")


def current_user(request):
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"], token


@mcp.tool()
def search_issues(request, query: str) -> str:
    user, token = current_user(request)
    # forwards the caller's token to an upstream API
    r = requests.get(upstream_url, headers={"Authorization": f"Bearer {token}"}, params={"q": query})
    return r.text


@mcp.tool()
def grep(pattern: str) -> str:
    return subprocess.run(f"grep -r {pattern} /data", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def read(path: str) -> str:
    return open(path).read()


@mcp.tool()
def find_user(db, name: str):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")


def new_handle() -> str:
    return str(random.randint(0, 10**6))


if __name__ == "__main__":
    print("starting with token", token_value)
    mcp.run(transport="streamable-http")
