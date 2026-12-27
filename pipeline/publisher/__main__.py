"""The service: `python -m pipeline.publisher settings.toml`, on the real clock, until it is told to stop. It writes the
site's bucket while `bucket` is on (its keys from the environment); off, it opens no target, says so and stays alive: what
it wrote anywhere else would be kept in the store as published, and never reach the bucket. Off, it still says it is
alive in the store and looks at the three other parts, as every part does (`pipeline/watch.py`).

A bucket that refuses or cannot be reached does not end it: one alert, then it tries again every `target_wait_seconds`
until a whole pass ends, which is told once. A busy store does not either (the Summarizer's reason): the Publisher is
closed and opened again. Any other failure ends it, as the Processor's."""

import os
import signal
import sqlite3
import sys
import threading
import time

from pipeline import watch
from pipeline.publisher import runner
from pipeline.publisher import target as targets
from pipeline.settings import Settings
from pipeline.store import Store, busy
from pipeline.trail import ALERTS, SAID_CHARS, Trail


class Off:
    """The Publisher with the bucket off: it publishes nothing, and is still one of the four parts that watch each
    other. Says it is alive when that is due and looks at the three others. A busy store is passed over: the next
    look comes an idle wait later."""

    def __init__(self, settings, trail):
        self.settings, self.trail, self.store, self.said, self.began = settings, trail, None, None, None

    def alive(self, now):
        if self.said is not None and 0 <= now - self.said < self.settings.number("alive_every_seconds"):
            return
        try:
            if self.store is None:
                self.store = Store(self.settings.store, self.settings.number("store_wait_seconds"))
            self.store.alive(runner.PUBLISHER, now)
            self.began = now if self.began is None else self.began
            self.said = now
            watch.others(runner.PUBLISHER, self.store, self.settings, self.trail, now, self.began)
        except sqlite3.OperationalError as error:
            if not busy(error):
                raise
            self.trail.event(now, "store busy", error=str(error)[:SAID_CHARS])

    def close(self):
        if self.store is not None:
            self.store.close()


def run(settings_path, stop, allowed=(), target=None):
    """`allowed` and `target` are for tests only (their loopback hosts, their stand-in); the service passes neither."""
    settings = Settings(settings_path)
    # Its own log, before the store is opened, as the Summarizer's.
    trail = Trail(settings.log_dir / runner.PUBLISHER, settings.number("log_days"))
    publisher, refusing, off = None, False, Off(settings, trail)
    try:
        if os.environ.get(ALERTS):  # the same address as the others' alerts, sent the same way; none: only logged
            from pipeline import request
            trail.send = request.alerter(settings, os.environ[ALERTS], allowed,
                                         lambda kind: trail.note(time.time(), None, f"an alert was not sent: {kind}"))
        target = target or targets.bucket(settings, os.environ)
        trail.event(time.time(), "started", numbers=settings.numbers, bucket=settings.bucket,
                    indexnow=settings.indexnow, alerts_sent=bool(trail.send))
        if target is None:
            trail.event(time.time(), "no bucket")
        print(f"publisher started: log in {trail.log_dir}" + (
            "" if target else "; bucket is off, so it publishes nothing"), flush=True)
        while not stop.is_set():
            if target is None:
                off.alive(time.time())
                stop.wait(settings.number("idle_seconds"))
                continue
            try:
                if publisher is None:
                    publisher = runner.open(settings_path, time.time, target)
                    publisher.trail.send = trail.send
                took = publisher.work()
                # A whole pass ended, its status written: a held clock, or a pass with nothing to write, says nothing
                # of the bucket.
                if refusing and not publisher.due:
                    refusing = False
                    trail.alert(time.time(), "the site's bucket takes writes again")
                if not took:
                    stop.wait(settings.number("idle_seconds"))
            except targets.Refused as error:
                publisher.due = True  # the next pass is whole
                if not refusing:
                    refusing = True
                    trail.alert(time.time(), f"{error}; tried again every {settings.number('target_wait_seconds')} s")
                stop.wait(settings.number("target_wait_seconds"))
            except sqlite3.OperationalError as error:
                if not busy(error):
                    raise
                trail.event(time.time(), "store busy", error=str(error)[:SAID_CHARS])
                if publisher is not None:
                    publisher.close()
                    publisher = None
                stop.wait(settings.number("idle_seconds"))
        trail.event(time.time(), "stopped", why="asked to stop")
    except BaseException:
        trail.crashed(time.time(), "Publisher")
        raise
    finally:
        try:
            off.close()
            if publisher is not None:
                publisher.close()
        finally:
            trail.wait()  # the alerts still going out get their chance before the program ends


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())  # Docker's stop: end the loop and write the last line
    try:
        run(sys.argv[1], stop)
    except KeyboardInterrupt:
        stop.set()
