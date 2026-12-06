import pathlib
import re

import memxray


def test_package_version_matches_pyproject():
    text = (pathlib.Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert memxray.__version__ == re.search(r'^version = "([^"]+)"', text, re.M).group(1)
