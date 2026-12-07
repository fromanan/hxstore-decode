"""Expose decoded quoted envelopes and their corroborating body fragments."""

from dataclasses import asdict
from datetime import datetime
from email.utils import parsedate_to_datetime
from html import unescape

from hxdecode.body import html_to_text, iter_quoted_message_headers, resolve_body_fragment_bounds


def _sent_minute(value):
    value = " ".join(value.split())
    for pattern in ("%A, %B %d, %Y at %I:%M %p", "%A, %B %d, %Y %I:%M %p",
                    "%A, %B %d, %Y %H:%M", "%B %d, %Y at %I:%M %p", "%m/%d/%Y %I:%M %p"):
        try:
            return int(datetime.strptime(value, pattern).timestamp() // 60)
        except ValueError:
            continue
    try:
        return int(parsedate_to_datetime(value).timestamp() // 60)
    except (ValueError, OverflowError, OSError):
        return None


def _comparison_text(value):
    return "".join(unescape(value).casefold().split())


def decode_quote_evidence(html, text, bounds):
    """Decode quoted fields and verify them against independent sync ranges when present."""
    headers = list(iter_quoted_message_headers(text or ""))
    result = {
        "headers": [{**asdict(header), "sent_minute": _sent_minute(header.sent)} for header in headers],
        "normalized_body": _comparison_text(text) if text else None,
        "bounds": None, "corroborated_headers": 0, "fragments": [],
    }
    if not html or len(bounds) <= 1 or not (resolved := resolve_body_fragment_bounds(html, bounds)):
        return result

    preceding = []
    fragments = []
    previous_end = 0
    for start, end in resolved:
        section = list(iter_quoted_message_headers(html_to_text(html[previous_end:start])))
        if len(section) == 1:
            excerpt_html = html[start:end]
            excerpt_text = html_to_text(excerpt_html).strip()
            if excerpt_text and not any(iter_quoted_message_headers(excerpt_text)):
                fragments.append({
                    "quote_index": len(preceding) + 1, "quoted_text": excerpt_text, "quoted_html": excerpt_html,
                    "normalized_excerpt": _comparison_text(excerpt_text),
                })
        preceding.extend(section)
        previous_end = end
    result["bounds"] = resolved
    if preceding and headers[:len(preceding)] == preceding:
        result["corroborated_headers"] = len(preceding)
        result["fragments"] = fragments
    return result
