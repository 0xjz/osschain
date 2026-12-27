"""Private notification of new candidates to one Telegram chat.

The one exception to "output is local only", made deliberately and narrowly: a
daily job nobody reads is not monitoring. What is sent is the minimum needed to
know there is something to look at - package, versions, sizes, trigger names,
and for audits a number. **Never** patch text, changelog text, audit
observations, names or email addresses: those stay in the local database, where
`osschain candidates` reads them.

Credentials come only from the environment (`TELEGRAM_TOKEN`,
`TELEGRAM_CHAT_ID`). The bot API puts the token in the URL path, and httpx
quotes the URL in its exceptions, so every error is re-raised with the URL
removed rather than letting a traceback carry the token into a cron log.
"""

from __future__ import annotations

import os

import httpx

API = "https://api.telegram.org"
#: Telegram rejects longer messages; the report is truncated rather than split.
MAX_LENGTH = 4000


class NotifyError(RuntimeError):
    """Sending failed. The message never contains the token."""


def configured() -> bool:
    return bool(os.environ.get("TELEGRAM_TOKEN") and os.environ.get("TELEGRAM_CHAT_ID"))


def send(text: str) -> int:
    """Send ``text`` and return Telegram's message id."""
    token = os.environ.get("TELEGRAM_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat_id:
        raise NotifyError("TELEGRAM_TOKEN and TELEGRAM_CHAT_ID must both be set")
    if len(text) > MAX_LENGTH:
        text = text[: MAX_LENGTH - 20] + "\n… (truncated)"
    try:
        response = httpx.post(
            f"{API}/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": text, "disable_web_page_preview": "true"},
            timeout=30,
        )
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise NotifyError(f"telegram request failed: {type(exc).__name__}") from None
    if not body.get("ok"):
        description = str(body.get("description", "")).replace(token, "<token>")
        raise NotifyError(f"telegram refused: {response.status_code} {description}")
    return int(body["result"]["message_id"])
