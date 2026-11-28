import os

from app.core.config import settings
from app.scanners.base import ScannerAdapter


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"

    @property
    def executable(self) -> str:  # type: ignore[override]
        return settings.gitleaks_bin

    def build_argv(self, target, report_path):
        # --redact masks values at the source; the pipeline redacts again before persistence.
        return [self.executable, "git", "--redact", "--report-format", "json", "--report-path", report_path,
                "--exit-code", "0", "--no-banner", "--log-level", "error", target]

    def read_report(self, proc, report_path):
        return open(report_path, "rb").read() if os.path.isfile(report_path) else b"[]"

    def count_findings(self, data):
        return len(data) if isinstance(data, list) else 0
