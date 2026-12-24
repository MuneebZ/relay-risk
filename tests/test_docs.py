"""The integration guide is executable. Its commands, mapping and excerpts must stay true."""

import json
import re
import shlex
import tomllib
from pathlib import Path

import pytest

from relay.cli import main
from relay.collect.custom import Profile, read_profile

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs/integrate.md").read_text(encoding="utf-8")


def blocks(kind):
    return re.findall(rf"```{kind}\n(.*?)```", GUIDE, re.S)


def commands():
    text = "".join(blocks("sh")).replace("\\\n", " ")
    lines = [line.partition("|")[0] for line in text.splitlines()]
    return [shlex.split(line)[4:] for line in lines if line.startswith("uv run --offline relay ")]


def within(part, whole):
    """True if every value in the excerpt appears in the real output."""
    if isinstance(part, dict):
        return all(k in whole and within(v, whole[k]) for k, v in part.items())
    if isinstance(part, list) and part and isinstance(part[0], dict):
        return all(any(within(p, w) for w in whole) for p in part)
    return part == whole


@pytest.mark.parametrize("args", commands(), ids=lambda a: a[0])
def test_guide_commands_run(args, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert main(args) == 0
    assert capsys.readouterr().out


def test_guide_excerpts_match_real_output(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert len(commands()) == 4
    assert main(commands()[0]) == 0
    assert within(json.loads(blocks("json")[0]), json.loads(capsys.readouterr().out))
    sample = json.loads(blocks("json")[1])[0]
    record = json.loads((ROOT / "examples/desk.json").read_bytes())[0]
    assert sample.keys() <= record.keys()
    (shown,) = [Profile.model_validate(tomllib.loads(text)) for text in blocks("toml")]
    shipped = read_profile(ROOT / "examples/feeds.toml").feeds["desk"].fields
    listed = shown.feeds["desk"].fields.model_dump(exclude_none=True)
    assert listed.items() <= shipped.model_dump().items()


def test_local_links_resolve():
    for page in [ROOT / "README.md", ROOT / "SECURITY.md", *(ROOT / "docs").glob("*.md")]:
        for target in re.findall(r"\]\(([^)#\s]+)", page.read_text(encoding="utf-8")):
            if "://" not in target:
                assert (page.parent / target).exists(), (page.name, target)


def test_file_map_is_complete():
    tree = (ROOT / "docs/tree.md").read_text(encoding="utf-8")
    skip = {"__pycache__"}
    for folder in ("docs", "examples", "schemas", "src", "tests", "tools"):
        for path in (ROOT / folder).rglob("*"):
            if not skip & set(path.parts) and path.suffix != ".pyc":
                assert path.name in tree, path.relative_to(ROOT)
