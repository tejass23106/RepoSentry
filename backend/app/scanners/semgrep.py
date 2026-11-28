from app.core.config import settings
from app.scanners.base import ScannerAdapter


class SemgrepAdapter(ScannerAdapter):
    name = "semgrep"

    @property
    def executable(self) -> str:  # type: ignore[override]
        return settings.semgrep_bin

    def build_argv(self, target, report_path):
        return [self.executable, "scan", "--config", settings.semgrep_config, "--metrics", "off", "--json", "--quiet",
                "--disable-version-check", "--timeout", "30", "--max-target-bytes", "1000000", target]

    def count_findings(self, data):
        return len(data["results"])
