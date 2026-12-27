"""The hand-kept lists beside the settings that the Processor's material is read with (`reading.incident`): read
by the Summarizer and by the Publisher (an Incident with no document yet), apart from the Summarizer's runner so the
Publisher does not load it."""

import json

from pipeline.settings import SettingsError
from pipeline import mentions


def lists(settings):
    """The hand-kept lists the Processor's material is read with (`reading.incident`), the Summarizer's and the
    Publisher's: the known vendors (key: name), the hosts whose every page is news, the CNAs."""
    news_hosts, cnas = for_mentions(settings)
    try:
        vendors = json.loads(settings.vendors.read_text("utf-8")) if settings.vendors else {}
        if not isinstance(vendors, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in vendors.items()):
            raise ValueError("not key -> name")
    except (OSError, ValueError) as error:  # ValueError: not JSON, or JSON of another form
        raise SettingsError(f"vendors: {error}") from None
    return vendors, news_hosts, cnas


def for_mentions(settings):
    """The two of them an Incident's Mentions are made with, which the Processor reads too (it stores the list): the
    hosts whose every page is news, and the CNAs (None: none named)."""
    news_hosts = listed(settings.news_hosts, "news_hosts")
    try:
        cnas = mentions.read_cnas(json.loads(settings.cnas.read_text("utf-8"))) if settings.cnas else None
    except (OSError, ValueError) as error:  # ValueError: not JSON, or JSON of another form
        raise SettingsError(f"cnas: {error}") from None
    return news_hosts, cnas


def listed(path, name):
    """A hand-kept list of hosts (the setting `name`): a host a line, any case; a line that starts with # is a note.
    None named: no host."""
    if path is None:
        return ()
    try:
        lines = path.read_text("utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"{name}: {error}") from None
    return tuple(line.strip().lower() for line in lines if line.strip() and not line.lstrip().startswith("#"))
