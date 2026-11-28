from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RS_")

    database_url: str = "postgresql+psycopg://reposentry:reposentry@localhost:5432/reposentry"
    redis_url: str = "redis://localhost:6379/0"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    scoring_model_version: str = "v1-unimplemented"

    # storage (workspaces are worker-local; artifacts use local volume or S3/R2 object storage)
    data_root: str = "/data"
    scanner_home: str = "/tmp/reposentry-home"
    artifact_retention_days: int = 7   # PRD 16.2 suggested default
    workspace_ttl_minutes: int = 60    # stale clones are swept (SEC-07)
    storage_backend: str = "local"     # local | s3
    s3_endpoint_url: str | None = None
    s3_bucket: str | None = None
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None
    s3_region: str = "auto"

    # worker dispatch (local RQ worker | northflank_job manual burst trigger)
    worker_dispatch_mode: str = "local"  # local | northflank_job
    northflank_api_token: str | None = None
    northflank_project_id: str | None = None
    northflank_job_id: str | None = None
    northflank_api_base: str = "https://api.northflank.com/v1"
    northflank_timeout_seconds: float = 10.0

    # scan admission and recovery (SEC-10, NFR-05)
    max_active_scans: int = 3
    scan_stale_minutes: int = 45

    # acquisition limits (SEC-10)
    git_bin: str = "/usr/bin/git"
    git_timeout_seconds: int = 30
    clone_timeout_seconds: int = 180
    clone_depth: int = 200
    max_repo_mb: int = 300
    max_repo_files: int = 50_000

    # scanner execution limits (SEC-10)
    scanner_timeout_seconds: int = 300
    max_output_bytes: int = 25 * 1024 * 1024
    semgrep_bin: str = "/usr/local/bin/semgrep"
    semgrep_config: str = "/app/semgrep_rules.yaml"  # a registry pack, or a path to your own rules (works offline)
    osv_bin: str = "/usr/local/bin/osv-scanner"
    gitleaks_bin: str = "/usr/local/bin/gitleaks"
    trivy_bin: str = "/usr/local/bin/trivy"


settings = Settings()
