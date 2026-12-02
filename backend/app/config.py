from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Integrity Control Module"
    database_url: str = "sqlite:///./integrity.db"
    agent_api_key: str = "demo-agent-key"
    poll_interval: float = 2.0
    admin_user: str = "admin"
    admin_password: str = "local-admin-2026"
    operator_user: str = "operator"
    operator_password: str = "local-operator-2026"
    monitor_freshness_seconds: float = 30.0
    monitor_offline_seconds: float = 15.0
    monitor_clock_tolerance_seconds: float = 5.0
    monitor_worker_enabled: bool = True
    monitor_receiver_url: str = ""
    monitor_receiver_key: str = "local-receiver-key"
    monitor_demo_receiver_enabled: bool = False
    monitor_utc_offset_hours: float = 3.0  # местное время объекта контроля (Москва)
    anomaly_scoring_enabled: bool = True
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
