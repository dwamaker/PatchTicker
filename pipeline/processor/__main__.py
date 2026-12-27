"""The service: `python -m pipeline.processor settings.toml`, on the real clock, until it is told to stop."""

import os
import signal
import sys
import threading
import time

from pipeline.processor import runner
from pipeline.trail import ALERTS

# page_strip's default stays empty, and a start without the key says so.
NO_PAGE_STRIP = ("processor: page_strip is missing from the settings file; nothing is taken out of the pages of every"
                 " host before they are hashed and kept (the shipped pipeline/settings.toml holds its pattern)")


def run(settings_path, stop, allowed=()):
    """`allowed` is for tests only (their loopback hosts); the service below passes none."""
    processor = runner.open(settings_path, time.time)
    trail = processor.trail
    try:
        if os.environ.get(ALERTS):  # the same address as the Fetcher's alerts, sent the same way; none: only logged
            from pipeline import request
            trail.send = request.alerter(processor.settings, os.environ[ALERTS], allowed,
                                         lambda kind: trail.note(time.time(), None, f"an alert was not sent: {kind}"))
        trail.event(time.time(), "started", numbers=processor.settings.numbers, alerts_sent=bool(trail.send))
        if not processor.settings.strip_written:  # once a start
            trail.event(time.time(), "no page_strip")
            trail.alert(time.time(), NO_PAGE_STRIP)
        print(f"processor started: log in {trail.log_dir}", flush=True)
        while not stop.is_set():
            if not processor.work():
                stop.wait(processor.settings.number("idle_seconds"))
        trail.event(time.time(), "stopped", why="asked to stop")
    except BaseException:
        trail.crashed(time.time(), "Processor")
        raise
    finally:
        try:
            processor.close()
        finally:
            trail.wait()  # the alerts still going out get their chance before the program ends


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        run(sys.argv[1], stop)
    except KeyboardInterrupt:
        stop.set()
