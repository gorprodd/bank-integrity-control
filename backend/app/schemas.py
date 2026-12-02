from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ObjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    path: str = Field(min_length=1, max_length=1024)
    object_type: str = "file"
    criticality: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    owner: str = Field(default="security", min_length=1, max_length=255)


class ObjectRead(ObjectCreate):
    id: int
    status: str
    last_checked_at: datetime | None = None
    current_digest: str | None = None
    baseline_digest: str | None = None
    model_config = ConfigDict(from_attributes=True)


class BaselineRead(BaseModel):
    id: int
    object_id: int
    algorithm: str
    digest: str
    is_active: bool
    created_at: datetime
    approved_by: str | None
    model_config = ConfigDict(from_attributes=True)


class EventRead(BaseModel):
    id: int
    object_id: int
    event_type: str
    severity: str
    expected_digest: str | None
    actual_digest: str | None
    classification: str
    message: str
    change_request_id: int | None
    detected_at: datetime
    object_name: str | None = None
    workflow_status: str = "new"
    resolution: str = "unknown"
    assignee: str = ""
    event_uid: str | None = None
    source_path: str | None = None
    destination_path: str | None = None
    observed_at: datetime | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    model_config = ConfigDict(from_attributes=True)


class AgentEvent(BaseModel):
    path: str
    event_type: str = Field(pattern="^(created|modified|deleted|moved|check)$")
    actual_digest: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    event_uid: str | None = Field(default=None, max_length=64)
    destination_path: str | None = None
    observed_at: datetime | None = None
    read_error: str | None = None
    agent_name: str = "local-agent"


class ChangeRequestCreate(BaseModel):
    object_id: int
    title: str = Field(min_length=3, max_length=255)
    window_start: datetime
    window_end: datetime
    requested_by: str = "operator"


    @model_validator(mode="after")
    def valid_window(self):
        if self.window_start.tzinfo is None or self.window_end.tzinfo is None:
            raise ValueError("Нужно указать часовой пояс")
        if self.window_end <= self.window_start:
            raise ValueError("Конец окна должен быть позже начала")
        return self


class ChangeRequestRead(BaseModel):
    object_id: int
    title: str = Field(min_length=3, max_length=255)
    window_start: datetime
    window_end: datetime
    requested_by: str
    id: int
    status: str
    model_config = ConfigDict(from_attributes=True)


class AgentHeartbeat(BaseModel):
    agent_name: str
    host: str = "local"


class Reason(BaseModel):
    reason: str = Field(min_length=3, max_length=4000)

    @model_validator(mode="after")
    def meaningful(self):
        self.reason = self.reason.strip()
        if len(self.reason) < 3:
            raise ValueError("Укажите содержательное обоснование")
        return self


class EventReview(Reason):
    workflow_status: str = Field(pattern="^(new|in_progress|resolved|escalated)$")
    resolution: str = Field(pattern="^(unknown|planned|error|suspicious)$")
    assignee: str = Field(default="", max_length=255)

    @model_validator(mode="after")
    def completed(self):
        if self.workflow_status == "resolved" and self.resolution == "unknown":
            raise ValueError("Перед завершением разбора укажите результат")
        if self.workflow_status == "escalated" and not self.assignee.strip():
            raise ValueError("Укажите ответственного за расследование")
        return self
