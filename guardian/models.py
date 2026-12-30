"""Strict schemas at the untrusted-input boundary."""

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ToolCall(StrictModel):
    tool: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any]
    approval_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")


class ReadArguments(StrictModel):
    document_id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")


class TransferArguments(ReadArguments):
    destination: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")


@dataclass(frozen=True)
class Action:
    tool: Literal["documents.read", "transfers.send"]
    arguments: ReadArguments | TransferArguments


class UnknownTool(ValueError):
    pass


def validate_action(call: ToolCall) -> Action:
    if call.tool == "documents.read":
        return Action("documents.read", ReadArguments.model_validate(call.arguments))
    if call.tool == "transfers.send":
        return Action("transfers.send", TransferArguments.model_validate(call.arguments))
    raise UnknownTool("unknown_tool")
