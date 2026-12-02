"""Strict data parsing shared by file-oriented adapters."""

from pydantic import BaseModel, ValidationError

from sandbox_computer.schemas import SandboxComputerError


def parse_model[T: BaseModel](model: type[T], content: str, label: str) -> T:
    try:
        return model.model_validate_json(content)
    except ValidationError as error:
        fields = ", ".join(".".join(str(p) for p in item["loc"]) or "<root>" for item in error.errors())
        raise SandboxComputerError(
            "invalid-input",
            f"{label} validation failed at {fields}.",
            f"Provide JSON matching the documented {label} schema; inspect the capability help.",
        ) from error
