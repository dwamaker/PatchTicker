"""The service: `python -m pipeline.summarizer settings.toml`, on the real clock, until it is told to stop. Its key is
read from the environment (FETCHER_ANTHROPIC_API_KEY); with none it says so, asks nothing and stays alive.

A busy store (another program's write held past `store_wait_seconds`) does not end it: it is a restart inside the
process. The Summarizer is closed, waits `idle_seconds` and is opened again, so that what it held in memory (a reply
not yet landed, a request in flight) goes as at any restart, which loses nothing stored and pays for no stored Summary
twice. Any other failure of the store ends it, as the Processor's."""

import os
import signal
import sqlite3
import sys
import threading
import time

from pipeline.settings import Settings
from pipeline.store import busy  # moved with `SAID_CHARS`: the Publisher's program reads both
from pipeline.summarizer import runner
from pipeline.trail import ALERTS, SAID_CHARS, Trail


def run(settings_path, stop, allowed=()):
    """`allowed` is for tests only (their loopback hosts); the service below passes none."""
    settings = Settings(settings_path)
    # Its own log, before the store is opened: a store busy at the first open is waited out and said as any later one.
    trail = Trail(settings.log_dir / runner.SUMMARIZER, settings.number("log_days"))
    summarizer, started = None, False
    try:
        if os.environ.get(ALERTS):  # the same address as the other parts' alerts, sent the same way; none: only logged
            from pipeline import request
            trail.send = request.alerter(settings, os.environ[ALERTS], allowed,
                                         lambda kind: trail.note(time.time(), None, f"an alert was not sent: {kind}"))
        while not stop.is_set():
            try:
                if summarizer is None:
                    summarizer = runner.open(settings_path, time.time)
                    summarizer.trail.send, summarizer.stop = trail.send, stop
                if not started:
                    started, key = True, summarizer.model is not None
                    trail.event(time.time(), "started", numbers=settings.numbers, model=settings.model, key=key,
                                alerts_sent=bool(trail.send))  # whether there is a key, never its value
                    print(f"summarizer started: log in {trail.log_dir}" + (
                        "" if key else f"; no API key in {runner.KEY}, so it summarizes nothing"), flush=True)
                if not summarizer.work():
                    stop.wait(settings.number("idle_seconds"))
            except runner.Stopped:
                pass
            except sqlite3.OperationalError as error:
                if not busy(error):
                    raise
                trail.event(time.time(), "store busy", error=str(error)[:SAID_CHARS])
                shut(summarizer)
                summarizer = None
                stop.wait(settings.number("idle_seconds"))
        trail.event(time.time(), "stopped", why="asked to stop")
    except BaseException:
        trail.crashed(time.time(), "Summarizer")
        raise
    finally:
        try:
            shut(summarizer)
        finally:
            trail.wait()  # the alerts still going out get their chance before the program ends


def shut(summarizer):
    """Closes its store and lets its requests in flight go: a reply that comes for one is dropped."""
    if summarizer is None:
        return
    if summarizer.model is not None:
        summarizer.model.close()
    summarizer.close()


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())  # Docker's stop: end the loop and write the last line
    try:
        run(sys.argv[1], stop)
    except KeyboardInterrupt:
        stop.set()
