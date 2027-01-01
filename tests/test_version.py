import re
from pathlib import Path

import switchboard

ROOT = Path(__file__).resolve().parents[1]


def test_version_is_semver_0_x():
    assert re.fullmatch(r"0\.\d+\.\d+", switchboard.__version__)


def test_readme_and_changelog_carry_the_current_version():
    v = switchboard.__version__
    assert f"version-{v}-" in (ROOT / "README.md").read_text(encoding="utf-8")  # the badge
    top = re.search(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    assert top and top.group(1) == v


def test_pyproject_reads_the_version_from_the_package():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'dynamic = ["version"]' in text and 'version = {attr = "switchboard.__version__"}' in text
