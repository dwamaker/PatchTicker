"""When a request to a host may go. The one place in the Fetcher that makes anything wait.

A host with a documented limit (requests per window) is asked at most a share of it; any other host is asked no more
often than its gap. Both come down to a spacing between requests to that host. What a host says in a
`Retry-After` is kept up to `retry_after_max_seconds`; at 0 it is not read at all: a refused read is a failed read
and is asked again at its turn."""

import math
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

REFUSED = (403, 429, 503)  # what a host answers when it will not serve this client now


def host_of(address):
    """The host an address is on, spelled one way: no user, no trailing dot, no port when it is the scheme's own.
    A limit or a gap is kept under this name, so writing a host another way does not get past it."""
    try:
        parts = urlsplit(address)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:  # an Asked address may be anything; what is not an address fails when it is asked
        return ""
    if ":" in host:
        host = f"[{host}]"
    return host if port is None or port == {"http": 80, "https": 443}.get(parts.scheme.lower()) else f"{host}:{port}"


def url_key(url):
    """The same page however it is written: no scheme, www., fragment, trailing slash or utm_ tracking."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:  # "http://[..." in scraped text: kept as written, so it never matches a real page
        return url.strip()
    host = parts.netloc.lower().removeprefix("www.")
    query = "&".join(p for p in parts.query.split("&") if p and not p.lower().startswith("utm_"))
    return host + parts.path.rstrip("/") + (f"?{query}" if query else "")


def stated_wait(headers, now):
    """Seconds a `Retry-After` header asks for, as a number of seconds or as a date; None when there is none."""
    for name, value in headers or ():
        if name.lower() == "retry-after":
            try:
                return max(float(value), 0.0)
            except ValueError:
                try:
                    moment = parsedate_to_datetime(value)
                    if moment.tzinfo is None:  # "-0000" or no zone: UTC, never the machine's own zone
                        moment = moment.replace(tzinfo=timezone.utc)
                    return max(moment.timestamp() - now, 0.0)
                except (TypeError, ValueError, OverflowError, OSError):  # past what the clock can hold: no wait
                    return None
    return None


class Pacing:
    def __init__(self, settings, kept=None, keep=lambda host, free: None, take=lambda host, now, free: (True, free)):
        """`kept` is what an earlier run wrote down and `keep` writes it down: a restart keeps every gap and limit.
        `take` claims a host's next request where every program on the store sees it (`Store.take`): two programs
        ask a host out of one budget."""
        self.settings, self.keep, self.take = settings, keep, take
        self.free = dict(kept or {})  # host: when the next request to it may start
        self.batch = {}  # a host with its own count: (when its batch's first request started, how many started)

    def spacing(self, host):
        own = self.settings.hosts.get(host, {})
        if "limit_requests" in own:
            # At most floor(share of the limit) requests in a window; under one request a window, one per longer stretch.
            allowed = own["limit_requests"] * self.settings.of_host("limit_share", host)
            return own["limit_window_seconds"] / (math.floor(allowed) if allowed >= 1 else allowed)
        return own.get("gap_seconds", self.settings.number("host_gap_seconds"))

    def free_at(self, host):
        return self.free.get(host, 0.0)

    def started(self, host, now, gone=False):
        """A request to the host starts now, if this program has the host: False when another program on the store
        took it meanwhile, and then the host is free here when it is free there. `gone`: the request has gone
        already (where a redirect landed), so its gap is written whoever has the host.
        A host with its own `host_requests_at_once` takes that many starts, then waits its gap from the first."""
        first = now
        # shortcut: an open batch is kept in memory only, so a restart mid-batch may start up to 2N-1 in one gap, and
        # so may two programs on one store; keep it in the store if a host ever minds that.
        if count := self.settings.hosts.get(host, {}).get("host_requests_at_once"):
            first, n = self.batch.get(host, (now, 0))
            if now - first >= self.spacing(host):  # an old batch: this start opens a new one
                first, n = now, 0
            if n + 1 < count:
                self.batch[host] = first, n + 1
                return True
            self.batch.pop(host, None)
        free = max(self.free_at(host), first + self.spacing(host))
        if gone:
            self.keep(host, free)
            taken = True
        else:
            taken, free = self.take(host, now, free)
        self.free[host] = free
        return taken

    def forget(self, now):
        """A host that may be asked again is not remembered."""
        for host in [host for host, free in self.free.items() if free <= now]:
            del self.free[host]

    def answered(self, host, headers, now, status=None):
        most = self.settings.of_host("retry_after_max_seconds", host)
        # A wait is kept only from an answer that was no success: on a good answer (a 304 too) it is a stray header.
        good = status is not None and (200 <= status < 300 or status == 304)
        wait = stated_wait(headers, now) if most and not good else None
        if wait is not None and wait == wait:  # a number, not NaN
            wait = min(wait, most)
        elif status in REFUSED:  # a refusal that says nothing kept: the host is left alone a set while
            wait = self.settings.of_host("refused_hold_seconds", host) or None
        else:
            wait = None
        if wait is not None:
            self.batch.pop(host, None)  # the hold ends the batch: the starts after it open a fresh one
            self.free[host] = max(self.free_at(host), now + wait)
            self.keep(host, self.free[host])
