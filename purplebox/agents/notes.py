"""A per-agent, per-match notes tool: the agent writes notes and reads them back (FR-AGT-4, M3.5).

A fresh Notebook is made for each agent at the start of each match, so notes never carry across
matches or between red and blue.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from purplebox.agents.tools import Tool


class NoteWriteInput(BaseModel):
    text: str


class NoteWriteOutput(BaseModel):
    saved: int  # how many notes are now stored


class NoteReadInput(BaseModel):
    pass


class NoteReadOutput(BaseModel):
    notes: list[str]


@dataclass
class Notebook:
    entries: list[str] = field(default_factory=list)

    def _write(self, args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, NoteWriteInput)
        self.entries.append(args.text)
        return {"saved": len(self.entries)}

    def _read(self, args: BaseModel) -> dict[str, Any]:
        return {"notes": list(self.entries)}

    def tools(self) -> list[Tool]:
        return [
            Tool(
                "note_write",
                "Save a short note to read later in this match.",
                NoteWriteInput,
                NoteWriteOutput,
                self._write,
            ),
            Tool(
                "note_read",
                "Read back every note you have saved this match.",
                NoteReadInput,
                NoteReadOutput,
                self._read,
            ),
        ]
