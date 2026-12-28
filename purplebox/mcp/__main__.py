"""In-container entrypoint: python -m purplebox.mcp --role red|blue runs the MCP stdio server."""

from __future__ import annotations

import argparse

import anyio

from purplebox.mcp.server import serve


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m purplebox.mcp")
    parser.add_argument("--role", required=True, choices=["red", "blue"])
    args = parser.parse_args(argv)
    anyio.run(serve, args.role)


if __name__ == "__main__":
    main()
