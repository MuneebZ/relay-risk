"""Build a standalone, read-only inbox using Relay's content security policy."""

from ..report import render_page


def render(result, *, companion=""):
    return render_page(result, "inbox.html", "inbox.js", companion=companion)
