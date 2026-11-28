from app.core.config import settings
from app.scanners.base import ScannerAdapter


class OsvAdapter(ScannerAdapter):
    name = "osv-scanner"
    ok_codes = (0, 1)      # 1 = vulnerabilities found
    skip_codes = (128,)    # 128 = no supported packages found

    @property
    def executable(self) -> str:  # type: ignore[override]
        return settings.osv_bin

    def build_argv(self, target, report_path):
        return [self.executable, "scan", "source", "--recursive", "--format", "json", target]

    def count_findings(self, data):
        return sum(len(p.get("vulnerabilities", []))
                   for r in data.get("results") or [] for p in r.get("packages", []))
