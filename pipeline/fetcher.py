"""The Fetcher's schedule, with no clock and no network of its own.

A driver asks `due(now)` for the requests to start, sends them however it likes, and hands each answer to
`done(job, outcome, now)`. The service's driver uses threads and the real clock (__main__); tests drive the same object
on an injected clock. A Source with a request out is simply not due, so no Source ever waits for another."""

import shutil
from collections import Counter, namedtuple
from dataclasses import dataclass

from pipeline import paging, watch
from pipeline.pacing import REFUSED, Pacing, host_of
from pipeline.settings import Settings
from pipeline.store import FETCHER, PROCESSOR, Store, stamp
from pipeline.trail import Trail


@dataclass(eq=False)
class Read:
    """One turn of a Source: one request, or every page of a paged answer, all asking for one window."""
    started: float
    since: float | None
    until: float | None
    address: str  # the next request of this read
    page: int = 0


@dataclass(eq=False)
class Job:
    source: str
    address: str
    started: float
    read: Read
    page: int
    conditions: dict | None = None  # "changed since?": the headers that ask it, of a conditional Source


# A Source or an Asked address with no request out: when it may start, an Asked address or not, when it is due.
Waiting = namedtuple("Waiting", "start asked at source address host")
# An Asked address as the Processor has it now.
Asked = namedtuple("Asked", "interval host rests conditional")


def keep(store, trail, pacing, job, outcome, now, failure, progress=None, since=None, until=None):
    """Keeps one answer of a request in the store as received, writes its request to the trail and tells the pacing
    which host answered; returns its row and that host. `failure`: what is stored; `progress`: when its read started,
    for the store's progress (None: the program for past days, which keeps its own); `since`, `until`: its window."""
    row = store.add_answer(source=job.source, address=job.address, asked_at=job.started, answered_at=now,
                           status=outcome.status, headers=outcome.headers, body=outcome.body, failure=failure,
                           read=stamp(job.read.started), page=job.page, read_started=progress,
                           markdown=outcome.markdown, unconverted=outcome.unconverted, came_from=outcome.came_from,
                           since=since, until=until)
    trail.request(job.started, job.source, job.address, outcome.status,
                  None if outcome.body is None else len(outcome.body), now - job.started, outcome.failure,
                  row, job.page, outcome.came_from, outcome.unconverted)
    landed = host_of(outcome.came_from) if outcome.came_from else host_of(job.address)
    if landed != host_of(job.address):  # a redirect: the host that answered was asked too, and waits its gap
        pacing.started(landed, now, gone=True)
    pacing.answered(landed, outcome.headers, now, outcome.status)  # a wait is the answering host's
    return row, landed


class Fetcher:
    finished = False  # the program for past days ends when it has asked them all (`past.Past`); this one never does

    def __init__(self, settings, store, trail):
        self.settings, self.store, self.trail = settings, store, trail
        # Kept in the store: a restart keeps every gap, and another program on the store asks out of the same budget.
        self.pacing = Pacing(settings, store.paced(), store.pace, store.take)
        # When each Source is next asked: an interval after its last read started (a restart resumes), or at once.
        progress = store.progress()
        self.next = {name: progress[name][0] + settings.number("interval_seconds", name) if name in progress else 0.0
                     for name in settings.sources}
        self.window_end = {name: end for name, (_, end) in progress.items()}
        self.narrow = {}  # a windowed Source whose last window held too much: how wide its next ones are
        self.wide_at = {}  # such a Source: when it may be asked as wide as before
        self.disk_low = False
        self.started = {name: started for name, (started, _) in progress.items()}  # Source: when its last read began
        self.began = None  # when this Fetcher first looked: the Processor's time counts from here if it never spoke
        self.state, self.change_at = "alive", None
        self.status_at = None  # when the next status line is due in the log
        self.alive_at = None  # when its own sign of life is next due
        self.quiet_at = None  # when the next of the other parts would be silent
        failing = {name: row for name, row in store.failing().items() if name in settings.sources}
        self.failed = {name: count for name, (count, _) in failing.items()}  # Source: its failed reads in a row
        self.alerted = {name: at for name, (_, at) in failing.items() if at is not None}  # Source: its last alert
        # shortcut: a host refused and never asked again keeps its row; forget such rows if hosts run to many thousands.
        self.refusing = store.hosts_refused()  # host: (its refusals in a row, its last alert or None)
        self.reads = {}  # Source: its read under way
        self.out = set()  # Sources with a request out
        self.asked = {}  # Asked address: (its interval, its host, whether it rests, whether conditional), as the Processor has it now
        self.asked_last = store.asked_progress()  # Asked address: when it was last asked
        self.refused = store.asked_refused()  # Asked address: (its refusals in a row, until when it rests or None)
        self.host_rest = store.asked_hosts_refused()  # host: the same across its resting Asked addresses
        self.asking = set()  # Asked addresses with a request out
        self.on_host = Counter()  # requests out to each host

    def close(self):
        self.store.close()

    def watch(self, now):
        """Alive, slowed or stopped: only a matter of how long ago the Processor last said it was alive, so it needs
        no memory and comes back by itself. A change is written to the log. Its slowing is the telling of the
        Processor's silence, so it takes that telling in the store: no other part tells the same silence. The
        other parts are looked at as every part looks (`watch.others`), which changes nothing here."""
        if self.began is None:
            self.began = now
            self.status_at = now + self.settings.number("status_every_seconds")
        sign = self.store.last_alive(PROCESSOR)
        base = self.began if sign is None else sign
        dead, slow = self.settings.number("dead_after_seconds"), self.settings.number("dead_interval_seconds")
        stop = dead + self.settings.number("dead_turns") * slow
        state = "alive" if now - base < dead else "slowed" if now - base < stop else "stopped"
        self.change_at = None if state == "stopped" else base + (dead if state == "alive" else stop)
        if state != self.state:
            text = {
                "alive": "resumed: the Processor is alive again; every interval is back to its own",
                "slowed": f"slowed: no sign of life from the Processor for {dead} s; no interval is under {slow} s",
                "stopped": "stopped: still no sign of life from the Processor; nothing is fetched until it is back",
            }[state]
            if state == "alive":  # the silence ends
                self.store.back(PROCESSOR)
            elif self.state == "alive":  # it begins
                self.store.silent(PROCESSOR, now)
            self.trail.note(now, None, text)
            self.trail.alert(now, text)
            self.state = state
        self.quiet_at = watch.others(FETCHER, self.store, self.settings, self.trail, now, self.began)
        return state, slow

    def begin(self, name, now):
        """A new read: its window from our own clock, never from what an answer said."""
        self.started[name] = now
        source, since, until = self.settings.sources[name], None, None
        if source["windowed"]:
            overlap, last = self.settings.number("window_overlap_seconds", name), self.window_end.get(name)
            if last is None:  # never read: the look-back is fixed now, so a first read that fails is redone from here
                last = self.window_end[name] = now - self.settings.number("first_window_seconds") + overlap
                self.store.window_read(name, last, now)
            # A span the Processor could not read: the window goes back to where it was last read whole, never on.
            back = self.store.take_again(name, last, now)
            if back < last:
                self.trail.note(now, name, f"read again from {stamp(back - overlap)}, as the Processor asks")
                last = self.window_end[name] = back
            since = last - overlap
            if since >= now:  # a clock set back: never a window that starts after now
                since = now - overlap
            until = min(now, since + source.get("window_max_seconds", float("inf")))  # a long gap: several windows
            width = self.narrow.get(name)
            if width is not None and width < until - since:
                # One with more in it than a read may take: narrower, and the later part of it. From where the last
                # one started while that still moves on; with an overlap as long as the window itself (a Source
                # asked a day's worth every time) half of it is new, and at now it is the newest `width`.
                until = min(now, max(since + width, last + width / 2))
                since = until - width
        return Read(now, since, until, paging.fill(source["address"], since, until) if source["windowed"] else source["address"])

    def waiting(self, now):
        """A `Waiting` for every Source and every Asked address with no request out. The Asked addresses are read from the store each time:
        what the Processor writes is picked up without a restart, and the Fetcher writes none of it."""
        (state, slow), waiting = self.watch(now), []
        for name, at in self.next.items():
            if name not in self.out:
                read = self.reads.get(name)
                if read is None:  # between reads; a read under way goes on to its last page whatever the state
                    if state == "stopped":
                        continue
                    if state == "slowed" and name in self.started:
                        at = max(at, self.started[name] + slow)
                address = read.address if read else self.settings.sources[name]["address"]
                host = host_of(address)
                waiting.append(Waiting(max(at, self.pacing.free_at(host)), False, at, name, address, host))
        known, self.asked = self.asked, {}
        for address, interval, rests, conditional in self.store.asked(now):
            host = known[address].host if address in known else host_of(address)
            self.asked[address] = Asked(interval, host, rests, conditional)
            if address not in self.asking and state != "stopped":
                last = self.asked_last.get(address)
                # Never asked: at once. While the Processor is dead, no interval is under the slow one.
                at = 0.0 if last is None else last + (max(interval, slow) if state == "slowed" else interval)
                if rests:  # no page too often, or its host's pages refused too often: it rests (a rest from when it
                    # was written to rest is not kept to)
                    at = max(at, self.refused.get(address, (0, None))[1] or 0.0,
                             self.host_rest.get(host, (0, None))[1] or 0.0)
                waiting.append(Waiting(max(at, self.pacing.free_at(host)), True, at, None, address, host))
        for address in [a for a in self.asked_last if a not in self.asked and a not in self.asking]:
            del self.asked_last[address]  # no longer asked: not remembered for ever
        for address in [a for a in self.refused if a not in self.asked and a not in self.asking]:
            del self.refused[address]
            self.store.refused(address, 0, None)
        return waiting

    def room(self):
        """How many more requests may go out now."""
        return self.settings.number("requests_at_once") - len(self.out) - len(self.asking)

    def disk(self, now):
        """Less free on the store's disk than the setting: one alert, and one when there is room again."""
        least = self.settings.number("disk_free_alert_bytes")
        free = shutil.disk_usage(self.settings.store.parent).free
        if least and free < least and not self.disk_low:
            self.trail.alert(now, f"{free / 1e9:.1f} GB free on the disk of the store, under disk_free_alert_bytes")
        elif self.disk_low and free >= least:
            self.trail.alert(now, f"{free / 1e9:.1f} GB free on the disk of the store again")
        self.disk_low = bool(least) and free < least

    def status(self):
        """For the log: what the Fetcher is doing now and how large the store has grown."""
        return {"state": self.state, "out": len(self.out) + len(self.asking), "asked": len(self.asked),
                "failing": dict(self.failed)} | self.store.counts()

    def due(self, now):
        if self.alive_at is None or now >= self.alive_at:  # its own sign of life, written as every part writes one
            self.store.alive(FETCHER, now)
            self.alive_at = now + self.settings.number("alive_every_seconds")
        jobs, waiting = [], self.waiting(now)
        if now >= self.status_at:
            self.trail.event(now, "status", **self.status())
            self.disk(now)
            self.status_at = now + self.settings.number("status_every_seconds")
            self.pacing.forget(now)
            self.store.forget_paced(now)
        # A Source's turn comes before any Asked address; then the longest overdue first.
        for start, asked, _, name, address, host in sorted(waiting, key=lambda w: (w.asked, w.at)):
            if self.room() <= 0:
                break
            # The host may have been taken a moment ago; one that is slow to answer is not given more at once. Last,
            # the host is claimed in the store: another program on it may have it, and then nothing is marked as out.
            if (start <= now and self.pacing.free_at(host) <= now
                    and self.on_host[host] < self.settings.at_once(host)
                    and not (asked and len(self.asking) >= self.settings.number("asked_at_once"))
                    and self.pacing.started(host, now)):
                if asked:
                    read = Read(now, None, None, address)
                    self.asking.add(address)
                else:
                    read = self.reads.setdefault(name, self.reads.get(name) or self.begin(name, now))
                    self.out.add(name)
                self.on_host[host_of(read.address)] += 1
                if asked:  # "changed since?" only where the Processor or the settings say so
                    conditions = self.store.conditions(None, address) if self.asked[address].conditional else None
                else:
                    conditions = (self.store.conditions(name, read.address)
                                  if self.settings.sources[name].get("conditional") else None)
                jobs.append(Job(name, read.address, now, read, read.page, conditions))
        return jobs

    def next_due(self, now):
        """When `due` will next have something (a request, a line of the log, its own sign of life), or the
        Processor's state will change, as far as the schedule knows; None before the first `due`."""
        # No room, or a host with all it may have out: an answer comes first, and it wakes the loop.
        asked_full = len(self.asking) >= self.settings.number("asked_at_once")
        times = [w.start for w in self.waiting(now) if self.on_host[w.host] < self.settings.at_once(w.host)
                 and not (w.asked and asked_full)] if self.room() > 0 else []
        return min(times + [at for at in (self.change_at, self.status_at, self.alive_at, self.quiet_at)
                            if at is not None],
                   default=None)

    def done(self, job, outcome, now):
        name, read = job.source, job.read
        self.on_host[host_of(job.address)] -= 1
        if self.on_host[host_of(job.address)] <= 0:
            del self.on_host[host_of(job.address)]  # thousands of hosts over months: none kept at nought
        ok = outcome.status is not None and (200 <= outcome.status < 300
                                             or (outcome.status == 304 and bool(job.conditions)))
        kind = self.settings.sources[name]["paging"] if name is not None else None
        following, failed, too_much = None, None, False
        if ok and kind:
            following, failed, too_much = paging.turn(kind, job.address, outcome, job.page,
                                                      self.settings.number("pages_per_read", name))
        # The page at which a windowed read is cut (more pages than it may take, or a search that holds more than its
        # pages give) is stored with why: the read is not whole for the Processor either, and the narrower windows
        # asked next read that page again. A next page that cannot be followed is not: its page is worked as it came.
        stored = outcome.failure or (failed if too_much and read.until is not None else None)
        row, landed = keep(self.store, self.trail, self.pacing, job, outcome, now, stored, progress=read.started,
                           since=read.since, until=read.until)
        self.refusals(landed, outcome.status, now)  # whoever asked, as the host's hold above
        self.host_rests(job, outcome.status, now)
        if name is None:  # an Asked address: asked again an interval after this request started, whatever came back
            self.asking.discard(job.address)
            self.asked_last[job.address] = job.started
            self.counted(job, outcome.status, now)
            return
        self.out.discard(name)

        why = outcome.failure or f"status {outcome.status}"
        if failed:
            ok, why = False, failed
            self.trail.note(now, name, f"{why}; the read is redone")
        if too_much and read.until is not None:  # the next reads take half of the window, for as long as that is
            width = self.narrow[name] = max((read.until - read.since) / 2,
                                            self.settings.number("narrowest_window_seconds"))
            self.wide_at[name] = now + width
            self.trail.note(now, name, f"the next window is {width:.0f} s wide")
        if following:  # the read goes on, as soon as its host allows
            read.address, read.page = following, job.page + 1
            self.next[name] = now
            return

        del self.reads[name]
        self.heard(name, ok, why, now)
        behind = False
        if ok and read.until is not None:  # only a read that got every page moves the window
            self.window_end[name] = read.until
            self.store.window_read(name, read.until, read.started)
            if "chain_overlap_seconds" in self.settings.sources[name]:  # a link of the chain the Processor keeps
                self.store.whole(name, stamp(read.started), read.since, read.until, row)
            behind = read.until < read.started  # a long gap, cut: the next window follows at once
            # Caught up, and the narrower window asked for as long as it is wide: as wide as it may be again. Not at
            # the first success: a span that stays too full would fail at every other read.
            if not behind and now >= self.wide_at.get(name, 0):
                self.narrow.pop(name, None)
                self.wide_at.pop(name, None)
        # Interval from read to read; one that ran past its next turn is followed when it ends, never doubled. Behind,
        # a Source that names a bucket of its host's waits its interval too: its start counted its reads so.
        at_once = behind and "bucket_requests" not in self.settings.sources[name]
        self.next[name] = now if at_once else max(read.started + self.settings.number("interval_seconds", name), now)

    def counted(self, job, status, now):
        """An Asked address's answers in a row that gave no page: at asked_refusals it rests from that request and the
        count starts again; an answer with a page starts it again too. It rests asked_rest_seconds when the last of
        them was a refusal (a 4xx, or 429 or 503), and asked_failing_rest_seconds when it was no answer at all or
        another 5xx: a site that is down comes back sooner than one that turns us away. An address written not to rest
        is never counted."""
        if job.address not in self.asked or not self.asked[job.address].rests:
            return
        if status is not None and status < 400:
            if job.address in self.refused:
                del self.refused[job.address]
                self.store.refused(job.address, 0, None)
            return
        count, rest = self.refused.get(job.address, (0, None))[0] + 1, None
        host = host_of(job.address)  # the count and the rests are the host's own where it has them
        if count >= self.settings.of_host("asked_refusals", host):
            refused = status is not None and (status < 500 or status in REFUSED)
            rest = job.started + self.settings.of_host(
                "asked_rest_seconds" if refused else "asked_failing_rest_seconds", host)
            self.trail.note(now, None, f"{job.address}: no page {count} times in a row (the last: "
                                       f"{status or 'no answer'}); asked again from {stamp(rest)}")
            count = 0
        self.refused[job.address] = count, rest
        self.store.refused(job.address, count, rest)

    def host_rests(self, job, status, now):
        """The refusals (`pacing.REFUSED`) of a host's resting Asked addresses count in a row across its pages; at
        asked_refusals none of them is asked for asked_rest_seconds from that request, and the count starts again. Any
        other answer from the host, whoever asked, starts it again too; no answer at all leaves it. A Source's address
        and one written not to rest neither count nor rest."""
        if status is None:
            return
        host = host_of(job.address)
        count, rest = self.host_rest.get(host, (0, None))
        if status in REFUSED:
            if job.source is not None or job.address not in self.asked or not self.asked[job.address].rests:
                return
            count += 1
            if count >= self.settings.of_host("asked_refusals", host):
                rest, count = job.started + self.settings.of_host("asked_rest_seconds", host), 0
                self.trail.note(now, None, f"{host}: its pages refused {self.settings.of_host('asked_refusals', host)}"
                                           f" times in a row; none asked again before {stamp(rest)}")
        elif not count:
            return
        else:
            count = 0
        if rest is not None and rest <= now:  # a rest that is over needs no row
            rest = None
        if count or rest is not None:
            self.host_rest[host] = count, rest
        else:
            self.host_rest.pop(host, None)
        self.store.host_rests(host, count, rest)

    def refusals(self, host, status, now):
        """A host that turns us away alert_after_refusals times in a row (12-03: refusals, not rests), whoever asked,
        whatever rests lie between the refusals: told once, and once when it answers again; never again while the row
        goes on. A refusal is what holds a host (`pacing.REFUSED`). An answer of any other status ends the row; no
        answer at all is neither and leaves it."""
        if status is None:
            return
        count, told = self.refusing.pop(host, (0, None))
        if status not in REFUSED:
            if told is not None:
                self.trail.alert(now, f"{host}: answering again after {count} refusals in a row")
            if count:
                self.store.host_refused(host, 0, None)
            return
        count += 1
        if count >= self.settings.of_host("alert_after_refusals", host) and told is None:
            told = now
            self.trail.alert(now, f"{host}: {count} refusals in a row; the last: status {status}")
        self.refusing[host] = count, told
        self.store.host_refused(host, count, told)  # in the store: a restart goes on counting

    def heard(self, name, ok, why, now):
        """The operator hears of a Source that keeps failing: once, again at the repeat, and once when it answers."""
        if ok:
            if name in self.alerted:
                self.trail.alert(now, f"{name}: answering again after {self.failed[name]} failed reads in a row")
            if name in self.failed:
                self.store.recovered(name)
            self.failed.pop(name, None)
            self.alerted.pop(name, None)
            return
        count = self.failed[name] = self.failed.get(name, 0) + 1
        last = self.alerted.get(name)
        if count >= self.settings.number("alert_after_failures") and (
                last is None or now - last >= self.settings.number("alert_repeat_seconds")):
            self.alerted[name] = now
            self.trail.alert(now, f"{name}: {count} failed reads in a row; the last: {why}")
        self.store.failed(name, count, self.alerted.get(name))  # in the store: a restart goes on counting


def open(settings_path):
    settings = Settings(settings_path)
    return Fetcher(settings, Store(settings.store, settings.number("store_wait_seconds"), settings.number("body_zlib_level")),
                   Trail(settings.log_dir, settings.number("log_days")))
