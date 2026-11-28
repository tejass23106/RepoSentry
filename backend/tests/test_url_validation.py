import pytest

from app.core.errors import AppError
from app.core.url_validation import parse_github_url


@pytest.mark.parametrize("raw,expected", [
    ("https://github.com/pallets/flask", "https://github.com/pallets/flask"),
    ("https://github.com/pallets/flask/", "https://github.com/pallets/flask"),
    ("https://github.com/pallets/flask.git", "https://github.com/pallets/flask"),
    ("  https://GitHub.com/a-b/c_d.e  ", "https://github.com/a-b/c_d.e"),
])
def test_accepts(raw, expected):
    assert parse_github_url(raw).url == expected


@pytest.mark.parametrize("raw", [
    "", "http://github.com/a/b", "ssh://git@github.com/a/b", "file:///etc/passwd",
    "git@github.com:a/b.git", "https://gitlab.com/a/b", "https://github.com.evil.com/a/b",
    "https://user:pw@github.com/a/b", "https://github.com:8443/a/b", "https://github.com/a",
    "https://github.com/a/b/c", "https://github.com/a/b?x=1", "https://github.com/a/b#f",
    "https://github.com/../b", "https://github.com/a/b c", "https://github.com//b",
    "https://127.0.0.1/a/b", "https://github.com/a/b;rm -rf",
])
def test_rejects(raw):
    with pytest.raises(AppError) as exc:
        parse_github_url(raw)
    assert exc.value.code == "INVALID_REPOSITORY_URL"
