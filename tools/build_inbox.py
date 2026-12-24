"""Render only the reviewed, frozen public inbox. Never read a local catalog."""

import json
from hashlib import sha256
from pathlib import Path

from relay.collect.viewer import render

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "examples/inbox.json"
# Pin the public export separately from the full CISA digest in its metadata.
EXPORT_SHA256 = "76661cc5ee1cbacfd652adc0459184694d6dc9973cb4f3acc27d4f67144d7c10"


def build(snapshot=SNAPSHOT):
    text = snapshot.read_text(encoding="utf-8")
    if sha256(text.encode()).hexdigest() != EXPORT_SHA256:
        raise ValueError("unexpected public inbox snapshot")
    return render(json.loads(text), companion="index.html")


if __name__ == "__main__":
    (ROOT / "docs/inbox.html").write_text(build(), encoding="utf-8", newline="\n")
