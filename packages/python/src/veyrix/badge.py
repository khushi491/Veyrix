"""Shields.io endpoint JSON and a static SVG badge for a scan score."""

from __future__ import annotations

import json
from typing import Any
from xml.sax.saxutils import escape

SCHEMA_VERSION = 1
LABEL = "veyrix"
NO_SCORE_MESSAGE = "no score"
NO_SCORE_COLOR = "lightgrey"
LABEL_COLOR = "grey"

# Named shields.io colors. Thresholds are inclusive lower bounds.
COLOR_BRIGHTGREEN = "brightgreen"
COLOR_YELLOW = "yellow"
COLOR_ORANGE = "orange"
COLOR_RED = "red"

# Hex fills used by the static SVG. They match the shields.io named colors above.
SVG_FILLS = {
    COLOR_BRIGHTGREEN: "#4c1",
    COLOR_YELLOW: "#dfb317",
    COLOR_ORANGE: "#fe7d37",
    COLOR_RED: "#e05d44",
    NO_SCORE_COLOR: "#9f9f9f",
    LABEL_COLOR: "#555",
}

_CHAR_WIDTH = 7
_PAD = 10
_HEIGHT = 20


def score_color(score: int | None) -> str:
    """Return the badge color for a 0-100 score, or lightgrey when there is no score."""
    if score is None:
        return NO_SCORE_COLOR
    if score >= 90:
        return COLOR_BRIGHTGREEN
    if score >= 70:
        return COLOR_YELLOW
    if score >= 40:
        return COLOR_ORANGE
    return COLOR_RED


def badge_message(score: int | None) -> str:
    """Short right-hand badge text. Finding counts are omitted so the message stays short."""
    if score is None:
        return NO_SCORE_MESSAGE
    return f"{score}/100"


def badge_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Shields.io endpoint object computed from the scan report's numeric score."""
    score = report["score"]["score"]
    if score is not None and not isinstance(score, int):
        raise TypeError("score must be an integer or null")
    return {
        "schemaVersion": SCHEMA_VERSION,
        "label": LABEL,
        "message": badge_message(score),
        "color": score_color(score),
    }


def render_badge_json(report: dict[str, Any]) -> str:
    """Deterministic endpoint JSON. A repeat of the same score writes the same file."""
    return json.dumps(badge_payload(report), indent=2) + "\n"


def render_badge_svg(report: dict[str, Any]) -> str:
    """Self-contained static SVG. No network requests and no embedded scripts."""
    payload = badge_payload(report)
    label = str(payload["label"])
    message = str(payload["message"])
    color = str(payload["color"])
    label_width = _PAD * 2 + _CHAR_WIDTH * len(label)
    message_width = _PAD * 2 + _CHAR_WIDTH * len(message)
    width = label_width + message_width
    label_x = label_width / 2
    message_x = label_width + message_width / 2
    fill = SVG_FILLS[color]
    label_fill = SVG_FILLS[LABEL_COLOR]
    title = f"{label}: {message}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{_HEIGHT}" '
        f'role="img" aria-label="{escape(title)}">\n'
        f"  <title>{escape(title)}</title>\n"
        f'  <linearGradient id="s" x2="0" y2="100%">\n'
        f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        f'    <stop offset="1" stop-opacity=".1"/>\n'
        f"  </linearGradient>\n"
        f'  <clipPath id="r"><rect width="{width}" height="{_HEIGHT}" rx="3" fill="#fff"/>'
        f"</clipPath>\n"
        f'  <g clip-path="url(#r)">\n'
        f'    <rect width="{label_width}" height="{_HEIGHT}" fill="{label_fill}"/>\n'
        f'    <rect x="{label_width}" width="{message_width}" height="{_HEIGHT}" fill="{fill}"/>\n'
        f'    <rect width="{width}" height="{_HEIGHT}" fill="url(#s)"/>\n'
        f"  </g>\n"
        f'  <g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">\n'
        f'    <text x="{label_x:.1f}" y="15" fill="#010101" fill-opacity=".3">'
        f"{escape(label)}</text>\n"
        f'    <text x="{label_x:.1f}" y="14">{escape(label)}</text>\n'
        f'    <text x="{message_x:.1f}" y="15" fill="#010101" fill-opacity=".3">'
        f"{escape(message)}</text>\n"
        f'    <text x="{message_x:.1f}" y="14">{escape(message)}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )
