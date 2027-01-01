"""Request models shared by the API and ZIP import."""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from packet_engine import SessionSpec

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


def merge_session(values: dict, overrides: dict) -> None:
    """An explicit legacy interval (including zero) overrides the inherited timing mode."""
    if "interval" in overrides and "capture_profile" not in overrides:
        values["capture_profile"] = "fixed"
    if "protocol" in overrides and overrides["protocol"] != values.get("protocol", "http"):
        for key in ("request_hex", "response_hex", "http_mode"):
            values.pop(key, None)
    for direction in ("request", "response"):
        if direction + "_body" in overrides and direction + "_hex" not in overrides:
            values.pop(direction + "_hex", None)
    values.update(overrides)


def input_issue(issue: dict) -> dict:
    """Describe common Pydantic constraints without echoing user-supplied payloads."""
    context = issue.get("ctx", {})
    messages = {
        "missing": "请填写必填字段",
        "extra_forbidden": "未知字段，请核对名称",
        "int_parsing": "请填写整数",
        "int_type": "请填写整数",
        "int_from_float": "请填写整数",
        "float_parsing": "请填写数字",
        "bool_parsing": "请填写 true 或 false",
        "finite_number": "请填写有限数值",
        "string_pattern_mismatch": "字段格式有误",
        "greater_than_equal": f"最小值为 {context.get('ge')}",
        "less_than_equal": f"最大值为 {context.get('le')}",
        "less_than": f"必须小于 {context.get('lt')}",
        "string_too_long": f"最多 {context.get('max_length')} 个字符",
        "string_too_short": f"至少 {context.get('min_length')} 个字符",
        "literal_error": f"请使用 {context.get('expected')}",
    }
    location = ".".join(map(str, issue["loc"]))
    message = messages.get(issue["type"], issue["msg"].removeprefix("Value error, "))
    return {"field": location[:160] or "会话", "message": message[:350]}


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Project(RequestModel):
    name: Name
    description: str = Field(default="", max_length=2000)
    tags: list[Name] = Field(default_factory=list, max_length=30)
    defaults: dict = Field(default_factory=dict)

    @field_validator("defaults")
    @classmethod
    def validate_defaults(cls, value: dict) -> dict:
        # Keep the partial shape. Unspecified fields still inherit from the scenario.
        return SessionSpec.model_validate(value).model_dump(mode="json", exclude_unset=True)


class Cleanup(RequestModel):
    days: int = Field(ge=0, le=36500)
    confirmed_ids: list[Name] | None = None


class Scenario(RequestModel):
    name: Name = "手动构造"
    project_id: Name = "default"
    template_id: Name | None = None
    scenario: dict = Field(default_factory=dict)
    tshark: bool = False


class Template(RequestModel):
    project_id: Name = "default"
    name: Name
    category: Name = "自定义"
    difficulty: Name = "入门"
    description: str = Field(default="", max_length=2000)
    lesson: str = Field(default="", max_length=4000)
    scenario: SessionSpec


class TaskLog(BaseModel):
    time: str
    message: str


class Artifact(BaseModel):
    key: Name
    url: str
    filename: str
    size: int = Field(ge=0)
