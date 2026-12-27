"""Unit-suite collection tweaks.

Three modules exercise POSIX-only machinery: the match's MCP transport and server use AF_UNIX
sockets (unavailable on Windows), and the scan-tool test runs an executable `#!/bin/sh` stub (the
scan tool itself only ever runs inside the Linux runner image). The Windows leg of the CI matrix
skips these; Linux and macOS run the whole unit suite.
"""

import sys

collect_ignore: list[str] = []
if sys.platform == "win32":
    collect_ignore = [
        "mcp_surface/test_transport.py",
        "mcp_surface/test_server.py",
        "runner/test_scan.py",
    ]
