"""PostgreSQL text and search parameters cannot contain NUL (0x00); SQLite accepts it silently, which hides the problem
in tests. Everything untrusted that reaches the database goes through strip_nul first."""


def strip_nul(value):
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [strip_nul(v) for v in value]
    if isinstance(value, dict):
        return {strip_nul(k): strip_nul(v) for k, v in value.items()}
    return value
