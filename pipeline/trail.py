"""The trail: everything that happened, a line each, in a file per UTC day kept for a set number of days.

A log, not rows in the store. Four kinds of line, told apart by a key: a request (`address`), a note about a Source
(`note`), an alert (`alert`: what was or would have been sent to the operator), and an event of the program itself
(`event`: started, status, stopped, crashed). When something goes wrong, this file is where it is looked up, so nothing
that happens goes unwritten."""

import json
import sys
import threading
import traceback
from contextlib import suppress
from datetime import date, timedelta

from pipeline.store import stamp

ALERTS = "FETCHER_DISCORD_WEBHOOK"  # the environment variable with the address alerts go to; none: they are only logged
SAID_CHARS = 300  # of an error's text in a log line or an alert of the program itself: no request, nothing stored
# (not a setting: a log's cut, `pipeline/settings.py`)


class Trail:
    def __init__(self, log_dir, keep_days, send=None):
        self.log_dir, self.keep_days, self.send, self.day = log_dir, keep_days, send, None
        self.lock = threading.Lock()  # an alert that could not be sent is noted from its own thread
        log_dir.mkdir(parents=True, exist_ok=True)

    def write(self, line):
        day = line["at"][:10]
        with self.lock:
            if day != self.day:  # the first line of a day, or after a start: the files past their days go
                self.day, oldest = day, (date.fromisoformat(day) - timedelta(days=self.keep_days)).isoformat()
                for path in self.log_dir.glob("????-??-??.log"):
                    if path.stem < oldest:
                        path.unlink(missing_ok=True)
            with (self.log_dir / f"{day}.log").open("a", encoding="utf-8") as file:
                file.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")

    def request(self, asked_at, source, address, status, size, seconds, failure, row, page=0, came_from=None,
                unconverted=None):
        """One request. `id` is its row in the store. What is not the usual is added only when it is so: the page of
        a paged read, the address that answered after a redirect, why an HTML page got no Markdown."""
        line = {"at": stamp(asked_at), "source": source, "address": address, "status": status, "bytes": size,
                "seconds": round(seconds, 3), "failure": failure, "id": row}
        if page:
            line["page"] = page
        if came_from and came_from != address:
            line["from"] = came_from
        if unconverted:
            line["unconverted"] = unconverted
        self.write(line)

    def note(self, at, source, text):
        """Something about a Source that no single request's line says."""
        self.write({"at": stamp(at), "source": source, "note": text})

    def alert(self, at, text):
        """Something the operator should hear: sent whether or not its line could be written (a full disk), and the
        line's error still raised."""
        try:
            self.write({"at": stamp(at), "alert": text})
        finally:
            if self.send:
                self.send(text)

    def event(self, at, what, **more):
        """Something about the program itself."""
        self.write({"at": stamp(at), "event": what} | more)

    def crashed(self, at, name):
        """A part's program ends on an error (called in its `except`): the "crashed" line, and the alert but for a stop
        by hand (Ctrl-C). A full disk keeps neither from the other, and neither raises, so the error that ended the
        program is the one its `raise` raises."""
        with suppress(OSError):
            self.event(at, "crashed", error=traceback.format_exc())
        if not isinstance(sys.exc_info()[1], KeyboardInterrupt):
            with suppress(OSError):
                self.alert(at, f"the {name} crashed: {traceback.format_exc(limit=0).strip()[:SAID_CHARS]}")

    def wait(self):
        """At the program's end, a stop or a crash: the alerts still going out get their chance (`request.alerter`'s
        `wait`, `alert_deadline_seconds` at most). A sender that keeps no threads (a test's) has nothing to wait for."""
        if hasattr(self.send, "wait"):
            self.send.wait()
