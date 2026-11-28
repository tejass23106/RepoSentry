from app.core.config import settings
from app.scanners.base import ScannerAdapter


class TrivyAdapter(ScannerAdapter):
    """IaC/configuration checks only. Trivy vulnerability and secret scans stay off in the MVP (PRD 10.1)."""
    name = "trivy"

    @property
    def executable(self) -> str:  # type: ignore[override]
        return settings.trivy_bin

    def build_argv(self, target, report_path):
        return [self.executable, "config", "--format", "json", "--quiet", target]

    def count_findings(self, data):
        return sum(len(r.get("Misconfigurations") or []) for r in data.get("Results") or [])
