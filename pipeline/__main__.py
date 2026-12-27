"""The service: `python -m pipeline settings.toml`. Sends each due request on its own thread, on the real clock."""

import os
import queue
import signal
import sys
import threading
import time

from pipeline import fetcher, request
from pipeline.trail import ALERTS


def run(settings_path, stop, allowed=(), open=fetcher.open, name="Fetcher"):
    """`allowed` is for tests only (their loopback hosts); the service below passes none. `open` and `name`: the
    program for past days is run by this same loop (`pipeline.past`)."""
    f = open(settings_path)
    settings, trail = f.settings, f.trail
    try:
        if os.environ.get(ALERTS):
            trail.send = request.alerter(settings, os.environ[ALERTS], allowed,
                                         lambda kind: trail.note(time.time(), None, f"an alert was not sent: {kind}"))
        send, answers = request.sender(settings, allowed), queue.Queue()

        def one(job):
            # Every job comes back with an outcome, whatever happened on its thread: a job that never came back would
            # hold its Source and its host's place for good.
            try:
                outcome = send(job)
            except Exception as error:
                outcome = request.Outcome(failure=f"{type(error).__name__}: {error}")
            answers.put((job, outcome))
        # What it starts with, so a line of the log can be read against the settings of its day. Never a key.
        asks = sorted(getattr(f, "reached", settings.sources))  # the program for past days asks a few of the Sources
        trail.event(time.time(), "started", numbers=settings.numbers, client=settings.client, contact=settings.contact,
                    sources=asks, hosts=settings.hosts,
                    keys_for=sorted(request.keys_of(settings)), alerts_sent=bool(trail.send))
        print(f"{name.lower()} started: {len(asks)} Sources, log in {trail.log_dir}", flush=True)
        while not stop.is_set():
            now = time.time()
            for job in f.due(now):  # no more out at once than the setting, so that bounds the threads
                threading.Thread(target=one, args=(job,), daemon=True).start()
            if f.finished:  # only the program for past days: every day is asked
                break
            at = f.next_due(now)
            try:  # wake for an answer, for the next due time, or once a second to see `stop`
                job, outcome = answers.get(timeout=1 if at is None else min(max(at - now, 0), 1))
            except queue.Empty:
                continue
            f.done(job, outcome, time.time())
        trail.event(time.time(), "stopped", why="every past day is asked" if f.finished else "asked to stop",
                    **f.status())
    except BaseException:
        trail.crashed(time.time(), name)
        raise
    finally:
        try:
            f.close()
        finally:
            trail.wait()  # the alerts still going out get their chance before the program ends


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())  # Docker's stop: end the loop and write the last line
    try:
        run(sys.argv[1], stop)
    except KeyboardInterrupt:
        stop.set()
