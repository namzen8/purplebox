"""The MCP surface (M12.1): a stdio server that lets a coding agent play one side of a live match.

The server runs inside the controller container (so the gate/runner tokens never leave it) and talks
to the match child over a container-local unix socket; see transport.py for that socket protocol and
server.py for the MCP stdio server itself.
"""
