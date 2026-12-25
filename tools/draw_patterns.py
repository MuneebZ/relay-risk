"""Draw the four example patterns in docs/exposure.md as slack yarn, down the page.

Run from the repository root. The text of each picture is repeated in the guide's alt text.
"""

from pathlib import Path
from xml.sax.saxutils import escape

STEP, SAG = 92, 5
PATTERNS = {
    "schedule": [
        ("Work order from a prior shift", "old instruction recalled by"),
        ("Planning assistant", "proposes a change to"),
        ("Scheduling API and service identity", "moves an inspection"),
        ("Operator may miss a safety check", None),
    ],
    "support": [
        ("Request at API gateway", "needs tenant context from"),
        ("Support assistant", "makes a delegated read through"),
        ("Identity broker", "scope determines records in"),
        ("Shared data store", "puts an unrelated record in the reply"),
        ("Customer privacy loss", None),
    ],
    "release": [
        ("Issue with untrusted content", "suggests an edit in"),
        ("Coding workspace", "crosses the review boundary to"),
        ("CI/CD release identity", "authorises a deployment to"),
        ("Cloud control plane", "changes the service"),
        ("Availability or integrity loss", None),
    ],
    "fleet": [
        ("Endpoint telemetry", "sends a stale observation to"),
        ("Fleet assistant", "infers an incorrect fault for"),
        ("Device management service", "proposes a group action on"),
        ("Field endpoints", "are interrupted unnecessarily"),
        ("Service disruption", None),
    ],
}


def picture(steps):
    height = STEP * (len(steps) - 1) + 56
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 420 {height}" width="420" '
        f'height="{height}" font-family="system-ui,sans-serif">',
        f'<rect width="420" height="{height}" rx="4" fill="#09090a"/>',
    ]
    for i, (name, verb) in enumerate(steps):
        y = 28 + STEP * i
        out.append(f'<circle cx="32" cy="{y}" r="14" fill="none" stroke="#c9cacf"/>')
        out.append(
            f'<text x="32" y="{y + 4.5}" fill="#f8f7f4" font-size="13" '
            f'text-anchor="middle">{i + 1}</text>'
        )
        out.append(
            f'<text x="60" y="{y + 5.5}" fill="#f8f7f4" font-size="16" '
            f'font-weight="600">{escape(name)}</text>'
        )
        if verb:
            # The strand is 4 * sag * t * (1 - t) off the straight line, in whole dashes.
            top, bottom = y + 14, y + STEP - 14
            out.append(
                f'<path d="M32 {top}Q{32 - 2 * SAG} {(top + bottom) / 2} 32 {bottom}" fill="none" '
                f'stroke="#c9cacf" stroke-width="2" stroke-linecap="round" pathLength="67" '
                f'stroke-dasharray="3 5"/>'
            )
            out.append(
                f'<text x="60" y="{y + STEP / 2 + 5}" fill="#b4b4ba" font-size="14">'
                f"{escape(verb)}</text>"
            )
    return "\n".join([*out, "</svg>", ""])


if __name__ == "__main__":
    folder = Path("docs/patterns")
    folder.mkdir(exist_ok=True)
    for name, steps in PATTERNS.items():
        (folder / f"{name}.svg").write_text(picture(steps), encoding="utf-8")
