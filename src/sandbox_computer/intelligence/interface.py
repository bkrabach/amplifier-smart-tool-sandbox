"""Observable, cancellable model runs with no host or guest tool capability."""

from collections.abc import AsyncIterator
from typing import Any, Protocol

from pydantic import BaseModel, Field


class ModelEvent(BaseModel):
    kind: str
    text: str = ""


class ModelResult(BaseModel):
    output: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    cancelled: bool = False


class AgentRun(Protocol):
    @property
    def session_id(self) -> str | None: ...
    def events(self) -> AsyncIterator[ModelEvent]: ...
    async def cancel(self) -> None: ...
    async def steer(self, message: str) -> None: ...
    async def result(self) -> ModelResult: ...


class Intelligence(Protocol):
    implementation: str
    steering: str

    def preflight(self) -> None: ...
    async def start(self, prompt: str, schema: dict[str, Any], timeout: float = 90) -> AgentRun: ...
