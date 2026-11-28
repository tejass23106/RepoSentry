from app.normalization.gitleaks import normalize_gitleaks
from app.normalization.model import NormalizedFinding
from app.normalization.osv import normalize_osv
from app.normalization.semgrep import normalize_semgrep
from app.normalization.trivy import normalize_trivy

NORMALIZERS = {"semgrep": normalize_semgrep, "osv-scanner": normalize_osv,
               "gitleaks": normalize_gitleaks, "trivy": normalize_trivy}


def normalize(tool: str, data, version: str | None, root: str) -> list[NormalizedFinding]:
    return NORMALIZERS[tool](data, version, root)
