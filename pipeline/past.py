"""The second program, for past days: `python -m pipeline.past settings.toml`. Off as shipped.

Started with a day (`past_from` in the settings), it asks every Source that is asked for a time span for that day and
no other, then for the day before, and so on until it is `keep_days` back; then it ends. Slowly: one read of a Source
every `past_interval_seconds` (a day, a piece of one, a failed read asked again), and a Source begins its next day no
sooner than a day / `past_days_per_day` after it began the one it finished (0: no such limit; a restart keeps it, by
its row in the store); its speed limit: no new read begins while `past_pause_waiting` Incidents or more wait for a
Summary (the Summarizer's own count, `store.unsummarized`); every request out of the same budget per host as the
Fetcher's (`Store.take`). What it receives is kept under the Source's own name, as the Processor reads it. Nothing else of the Fetcher's is its
business: it asks no Asked address, writes no sign of life, tells nobody's silence, and keeps its own progress and
its own log. It asks only while the Processor says it is alive.

A day means something else per Source: for NVD the CVEs last changed that day, for the two searches what was made
that day. The schedule has the Fetcher's shape (`due`, `done`, `next_due`), so the same driver runs it."""

import math
import signal
import sys
import threading
from datetime import datetime, timezone

from pipeline import paging
from pipeline.__main__ import run as serve
from pipeline.fetcher import Job, Read, keep
from pipeline.pacing import Pacing, host_of
from pipeline.settings import DAY, Settings
from pipeline.store import PAST, PROCESSOR, Store, stamp, unsummarized
from pipeline.trail import Trail

EDGE = 1  # a span starts this many seconds before its piece: a Source may leave out both its edges (the story search)
# not a setting: one second, the unit of the epoch a search is filtered by at strict edges, makes its piece's start inclusive


def key(name):
    """A Source's name in the store's progress for this program: the Fetcher's row of that Source is another."""
    return PAST + name


class Past:
    def __init__(self, settings, store, trail):
        self.settings, self.store, self.trail = settings, store, trail
        self.pacing = Pacing(settings, store.paced(), store.pace, store.take)  # the Fetcher's budget, not one beside it
        first = datetime.fromisoformat(settings.past_from).replace(tzinfo=timezone.utc).timestamp() + DAY
        progress = store.progress()
        # Source: the moment it has asked back to (a restart goes on from there); never asked, the end of the first day.
        self.reached = {name: progress.get(key(name), (None, first))[1]
                        for name, source in settings.sources.items() if source["windowed"]}
        self.began, self.next = {}, {}  # Source: when it began the day it is asking; when its next read may start
        for name, at in self.reached.items():
            # Its row's time: when it began the day of the row's moment. A row still at the first day's end was only
            # told before any read (`due`): nothing was read, so it begins at once.
            began = progress.get(key(name), (None,))[0] if at != first else None
            if began is not None and at % DAY == 0:  # that day was finished: the next waits its gap, a restart too
                self.next[name] = began + self.gap()
            else:  # never read, or a day under way, which goes on at once
                self.next[name] = 0.0
                if began is not None:
                    self.began[name] = began
        self.reads, self.out = {}, set()  # Source: its read under way; Sources with a request out
        self.narrow = {}  # a Source whose span held too much: how wide its spans are to the end of that day
        self.failed = {}  # Source: its failed reads in a row
        self.finished, self.status_at = False, None
        self.told = set(progress)  # the rows in the store: the Processor's cut is read from them
        self.waiting, self.looked, self.paused = 0, None, False  # the Summarizer's waiting work as last counted, when

    def close(self):
        self.store.close()

    def gap(self):
        """From when a Source began a day to when it may begin the next: a day / past_days_per_day; 0, none."""
        days = self.settings.number("past_days_per_day")
        return DAY / days if days else 0.0

    def pause(self, now):
        """Whether no new read begins: the Incidents waiting for a Summary are past_pause_waiting or more (0: never).
        Counted at most once every alive_every_seconds; between, the last count holds."""
        limit = self.settings.number("past_pause_waiting")
        if limit and (self.looked is None or now >= self.looked + self.settings.number("alive_every_seconds")):
            self.looked, self.waiting = now, len(unsummarized(self.store.db))
        paused = bool(limit) and self.waiting >= limit
        if paused != self.paused:  # normal running, not an alert: once when it pauses, once when it goes on
            self.trail.event(now, "paused" if paused else "going on", waiting=self.waiting)
            self.paused = paused
        return paused

    def floor(self, now):
        """What is further back than this is dropped by the Processor: nothing before it is asked for."""
        return now - self.settings.number("keep_days") * DAY

    def alive(self, now):
        """Whether the Processor says it is alive: only then is anything asked, so nothing piles up unworked."""
        sign = self.store.last_alive(PROCESSOR)
        return sign is not None and now - sign < self.settings.number("dead_after_seconds")

    def begin(self, name, now):
        """A new read: the span that ends where the Source has asked back to, a day wide or as wide as its Source
        may be asked, and never over midnight (UTC): a day at a time."""
        source, end = self.settings.sources[name], min(self.reached[name], now)
        width = min(DAY, source.get("window_max_seconds", DAY), self.narrow.get(name, DAY))
        start = max(end - width, (math.ceil(end / DAY) - 1) * DAY)
        return Read(now, start, end, paging.fill(source["address"], start - EDGE, end))

    def status(self):
        return {"reached": {name: stamp(at) for name, at in self.reached.items()}, "out": len(self.out),
                "failing": dict(self.failed), "paused": self.paused, "waiting": self.waiting}

    def due(self, now):
        if self.status_at is None:
            self.status_at = now + self.settings.number("status_every_seconds")
        elif now >= self.status_at:
            self.trail.event(now, "status", **self.status())
            self.status_at = now + self.settings.number("status_every_seconds")
        # Before anything is asked: how far back each Source has asked, in the store. The Processor's cut follows
        # these rows (its `cut`), so it is back at a day before that day's first answer can come.
        for name in self.reached:
            if key(name) not in self.told:
                self.store.window_read(key(name), self.reached[name], now)
                self.told.add(key(name))
        jobs, floor = [], self.floor(now)
        alive = self.alive(now)
        paused = alive and self.pause(now)
        for name in self.reached if alive else ():
            if name in self.out:
                continue
            read = self.reads.get(name)
            if read is None:
                if self.reached[name] <= floor or now < self.next[name] or paused:
                    continue
                read = self.begin(name, now)
            host = host_of(read.address)
            # Last, the host is claimed in the store: the Fetcher may have it, and then this read waits its turn.
            if self.pacing.free_at(host) <= now and self.pacing.started(host, now):
                self.reads[name] = read
                self.out.add(name)
                self.began.setdefault(name, now)  # the first read of a day: the day begins
                jobs.append(Job(name, read.address, now, read, read.page))
        self.finished = not self.reads and all(at <= floor for at in self.reached.values())
        return jobs

    def next_due(self, now):
        """When `due` will next have something, as far as the schedule knows; None when every day is asked."""
        if self.finished:
            return None
        if not self.alive(now):  # looked at again when the Processor may have spoken
            return now + self.settings.number("alive_every_seconds")
        floor, times = self.floor(now), [self.status_at]
        # Paused, a new read waits for the next count; a read under way does not.
        look = self.looked + self.settings.number("alive_every_seconds") if self.paused else 0.0
        for name, at in self.reached.items():
            read = self.reads.get(name)
            if name not in self.out and (read or at > floor):
                address = read.address if read else self.settings.sources[name]["address"]
                times.append(max(0.0 if read else max(self.next[name], look), self.pacing.free_at(host_of(address))))
        return min(times)

    def done(self, job, outcome, now):
        name, read, source = job.source, job.read, self.settings.sources[job.source]
        self.out.discard(name)
        # No time of the read with it: the Source's progress in the store is the Fetcher's, and is left alone.
        row, _ = keep(self.store, self.trail, self.pacing, job, outcome, now, outcome.failure)
        ok = outcome.status is not None and 200 <= outcome.status < 300
        why, following, too_much = outcome.failure or f"status {outcome.status}", None, False
        if ok and source["paging"]:
            following, failed, too_much = paging.turn(source["paging"], job.address, outcome, job.page,
                                                      self.settings.number("pages_per_read", name))
            ok, why = not failed, failed or why
        if following:  # the read goes on, as soon as its host allows
            read.address, read.page = following, job.page + 1
            return
        del self.reads[name]
        self.next[name] = read.started + self.settings.number("past_interval_seconds")  # the gap between its reads, every read
        heard = self.settings.number("alert_after_failures")
        if ok:  # only a read that got every page moves back
            self.reached[name] = read.since
            self.store.past_read(key(name), read.since, self.began[name])
            if "chain_overlap_seconds" in source:  # a link of the chain the Processor keeps, as the Fetcher's reads
                self.store.whole(name, stamp(read.started), read.since, read.until, row)
            if read.since % DAY == 0:  # the day is asked: the next one starts as wide as a span may be, after its gap
                self.narrow.pop(name, None)
                self.next[name] = max(self.next[name], self.began.pop(name) + self.gap())
            if (count := self.failed.pop(name, 0)) >= heard:
                self.trail.alert(now, f"past days, {name}: answering again after {count} failed reads in a row")
            return
        if too_much:  # the later half next, and no wider to the end of that day
            self.narrow[name] = max((read.until - read.since) // 2,
                                     self.settings.number("past_narrowest_window_seconds"))
        count = self.failed[name] = self.failed.get(name, 0) + 1
        self.trail.note(now, name, f"{why}; the span is asked again"
                                   + (f", {self.narrow[name]:.0f} s of it" if too_much else ""))
        if count == heard:  # once; its log says the rest
            self.trail.alert(now, f"past days, {name}: {count} failed reads in a row; the last: {why}")


def open(settings_path):
    settings = Settings(settings_path)
    return Past(settings, Store(settings.store, settings.number("store_wait_seconds"), settings.number("body_zlib_level")),
                Trail(settings.log_dir / "past", settings.number("log_days")))


def run(settings_path, stop, allowed=()):
    """`allowed` is for tests only, as the Fetcher's. With no day named it opens nothing and asks nothing."""
    if not Settings(settings_path).past_from:
        print("no day named (past_from in the settings): nothing is asked", flush=True)
        return
    serve(settings_path, stop, allowed, open, "Fetcher for past days")


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        run(sys.argv[1], stop)
    except KeyboardInterrupt:
        stop.set()
