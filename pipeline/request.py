"""One HTTP request. Returns what came back or what went wrong; a transport failure is a value, never an exception.

Only public addresses are asked. The check sits where the connection is made, so it holds for the first address, for
every redirect and for a name whatever it resolves to, and the connection goes to the very address that was checked."""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from pipeline import conversion, unpack
from pipeline.pacing import host_of
from pipeline.settings import SettingsError

CHUNK = 1 << 16
OUT = threading.local()  # the connections of the request a thread is making


@dataclass
class Outcome:
    status: int | None = None
    headers: list | None = None
    body: bytes | None = None
    failure: str | None = None
    came_from: str | None = None  # the address that answered, after any redirect
    markdown: str | None = None
    unconverted: str | None = None


class Refused(OSError):
    pass


NAT64 = ipaddress.ip_network("64:ff9b::/96")  # the well-known prefix; 64:ff9b:1::/48 is local use: not global


def public(ip):
    """Whether an address is on the public internet: not private, local, reserved or multicast, and an IPv4 address
    inside an IPv6 one (mapped, or NAT64's prefixes) judged as itself."""
    ip = ipaddress.ip_address(ip)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    elif ip.version == 6 and ip in NAT64:
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def connector(allowed):
    """`allowed` holds (address, port) pairs that may be reached although they are not public: the loopback hosts of
    the tests. The program as shipped passes none."""
    def connect(address, timeout=None, source_address=None):
        host, port = address
        late = getattr(OUT, "late", None)
        if late is not None and late.is_set():  # a redirect that comes at the deadline starts nothing new
            raise TimeoutError("the request's deadline has passed")
        found = list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        for ip in found:  # one address of a name that is not public refuses the name
            if not public(ip) and (ip, port) not in allowed:
                raise Refused(f"{host} is {ip}: not a public address")
        end = getattr(OUT, "end", None)  # the request's deadline: one connect per address must not pass it
        for n, ip in enumerate(found):
            wait = timeout
            if end is not None:
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError("the request's deadline has passed")
                if not isinstance(timeout, (int, float)) or timeout > left:
                    wait = left
            try:
                return socket.create_connection((ip, port), wait)
            except OSError:
                if n == len(found) - 1:
                    raise
    return connect


class Handler(urllib.request.AbstractHTTPHandler):
    def __init__(self, connect, keys, plain):
        super().__init__()
        self.connect, self.tls, self.keys, self.plain = connect, ssl.create_default_context(), keys, plain

    def prepare(self, asked):
        """A host's key goes to that host and no further: it is set here, for the host about to be asked, so a
        redirect carries none along; and only over HTTPS (the tests' loopback hosts apart)."""
        host = host_of(asked.full_url)
        for name, _ in self.keys.values():
            asked.remove_header(name.capitalize())
        if host in self.keys and (asked.type == "https" or host in self.plain):
            asked.add_unredirected_header(*self.keys[host])
        return self.do_request_(asked)

    http_request = https_request = prepare

    def connection(self, kind):
        def make(host, **more):
            made = kind(host, **more)
            made._create_connection = self.connect  # http.client's one place where a connection is made
            getattr(OUT, "connections", []).append(made)  # so the request's deadline can cut it
            return made
        return make

    def http_open(self, asked):
        return self.do_open(self.connection(http.client.HTTPConnection), asked)

    def https_open(self, asked):
        return self.do_open(self.connection(http.client.HTTPSConnection), asked, context=self.tls)


class Redirects(urllib.request.HTTPRedirectHandler):
    """Pacing knows the host that was asked, not where a redirect lands. So no redirect is followed onto a host with a
    documented limit: such a host is asked by its own address or not at all, and its limit cannot be passed this way.
    Nor from another host onto one whose addresses have no page of their own (`own_pages = false`, a forum): what
    answers there is a thread's whole page, never the page of the address that was asked. Such a host's own
    redirects are followed (a thread's `latest` onto its last page)."""

    def __init__(self, limited, unowned=frozenset()):
        self.limited, self.unowned = limited, unowned

    def redirect_request(self, asked, fp, code, msg, headers, newurl):
        onto = host_of(newurl)
        if onto in self.limited:
            raise Refused(f"a redirect onto {onto}, a host with a documented limit, is not followed")
        if onto in self.unowned and host_of(asked.full_url) != onto:
            raise Refused(f"a redirect from another host onto {onto}, a host whose addresses have no page of their"
                          f" own, is not followed")
        return super().redirect_request(asked, fp, code, msg, headers, newurl)


def keys_of(settings):
    """{host: (header, its value)} for every host whose key is in the environment now."""
    keys = {}
    for host, own in settings.hosts.items():
        value = os.environ.get(own.get("key_env", ""), "")
        if value:
            if not value.isascii() or not value.isprintable():  # named, never shown
                raise SettingsError(f"{own['key_env']} (environment): not one line of plain text")
            keys[host] = own["key_header"], own.get("key_prefix", "") + value
    return keys


def opener(allowed=(), keys=None, limited=(), unowned=()):
    """HTTP and HTTPS only, straight to the host: no proxy from the environment, no file or FTP address."""
    made, plain = urllib.request.OpenerDirector(), {f"{address}:{port}" for address, port in allowed}
    for handler in (Handler(connector(frozenset(allowed)), keys or {}, plain),
                    Redirects(frozenset(limited), frozenset(unowned)),
                    urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor(),
                    urllib.request.UnknownHandler()):
        made.add_handler(handler)
    return made


def read(response, started, deadline, cap):
    chunks, size = [], 0
    while chunk := response.read(CHUNK):
        chunks.append(chunk)
        size += len(chunk)
        if size > cap:  # a failure, never a body cut at the cap
            raise ValueError(f"the answer is larger than size_cap_bytes ({cap})")
        if time.monotonic() - started > deadline:
            raise TimeoutError("the answer did not end before the deadline")
    stated = response.headers.get("Content-Length", "")
    # A 304 may state the length of what it stands for, and never has a body.
    if stated.isdigit() and size < int(stated) and getattr(response, "status", None) != 304:  # the host closed early; http.client says nothing of it
        raise ValueError(f"the answer ended after {size} of the {stated} bytes it stated")
    return b"".join(chunks)


def cutter(connections, late, over, deadline, again=1.0):
    """The deadline of a whole request: its connections are shut, so whatever it waits for ends now. A host that
    sends a byte now and then cannot hold a request past it. Shut again every `again` seconds until the request is
    over: a connection that had no socket yet when the deadline came is shut on a later pass."""
    if over.wait(deadline):
        return
    late.set()
    while True:
        for connection in list(connections):
            try:
                connection.sock.shutdown(socket.SHUT_RDWR)
            except (AttributeError, OSError):  # not connected yet, or closed already
                pass
        if over.wait(again):
            return


def send(open_address, address, deadline, cap, agent, conditions=None):
    started, late, over = time.monotonic(), threading.Event(), threading.Event()
    # This thread's request: the connections it opens, redirects included, and when its deadline comes.
    OUT.connections, OUT.late, OUT.end = [], late, started + deadline
    threading.Thread(target=cutter, args=(OUT.connections, late, over, deadline), daemon=True).start()
    try:
        # A host answered 403 to a request with no Accept header. gzip: a large list travels at a fraction of its
        # size; it is unpacked before it is stored.
        asked = urllib.request.Request(address, headers={"User-Agent": agent, "Accept": "*/*",
                                                         "Accept-Encoding": "gzip"} | (conditions or {}))
        try:
            response = open_address(asked, timeout=deadline)
        except urllib.error.HTTPError as error:  # an error status is an answer too, kept as received
            response = error
        with response:
            headers = [list(h) for h in response.headers.items()]
            body = unpack.plain(read(response, started, deadline, cap), headers, cap)
            if late.is_set():  # cut off in the middle: what came is not the answer
                raise TimeoutError
            return Outcome(response.status, headers, body, came_from=response.url)
    except Exception as error:  # whatever an address or a host does, the request ends as a value, never as a lost job
        if late.is_set():
            return Outcome(failure=f"TimeoutError: timed out: the request did not end before its deadline ({deadline} s)")
        return Outcome(failure=f"{type(error).__name__}: {error}")
    finally:
        over.set()
        OUT.end = None  # a later connect on this thread (not a request's) has no deadline of this one


def alerter(settings, address, allowed=(), failed=None):
    """What sends an alert to a Discord webhook: on a thread of its own, so one that fails or hangs holds up nothing.
    The address is never written anywhere; `failed` is told the kind of error of an alert that was not sent. Its
    `wait()`, at the program's end (a stop or a crash), gives the alerts still going out their chance:
    `alert_deadline_seconds` for them all, then the program ends whatever they do."""
    open_address, agent = opener(allowed).open, f"{settings.client} (+{settings.contact})"
    out = set()  # the threads of the alerts still going out (added once started: one never started cannot be joined)

    def post(text):
        try:
            # No mention in an alert's text pings anyone, whatever a failure's text holds.
            body = json.dumps({"content": text[:1900], "allowed_mentions": {"parse": []}}).encode("utf-8")
            asked = urllib.request.Request(address, body, {"Content-Type": "application/json", "User-Agent": agent})
            with open_address(asked, timeout=settings.number("alert_deadline_seconds")):
                pass
        except Exception as error:
            print(f"an alert was not sent: {type(error).__name__}", file=sys.stderr)
            if failed:
                failed(type(error).__name__)
        finally:
            out.discard(threading.current_thread())

    def send(text):
        thread = threading.Thread(target=post, args=(text,), daemon=True)  # a daemon: past `wait`, nothing holds the end
        thread.start()
        out.add(thread)

    def wait():
        end = time.monotonic() + settings.number("alert_deadline_seconds")
        for thread in list(out):
            thread.join(max(end - time.monotonic(), 0))
    send.wait = wait
    return send


def sender(settings, allowed=()):
    """What a driver calls for each job."""
    limited = {host for host, own in settings.hosts.items() if "limit_requests" in own}
    unowned = {host for host in settings.hosts if settings.unasked(host) == "no_page"}
    open_address = opener(allowed, keys_of(settings), limited, unowned).open
    agent = f"{settings.client} (+{settings.contact})"

    def ask(job):
        host = host_of(job.address)  # the host asked: a redirect onto another keeps this one's deadline and cap
        outcome = send(open_address, job.address, settings.of_host("deadline_seconds", host),
                       settings.of_host("size_cap_bytes", host), agent, job.conditions)
        # Converted here, on the request's own thread, so a large page holds up no other Source.
        outcome.markdown, outcome.unconverted = conversion.markdown(
            outcome.body, outcome.headers, outcome.came_from or job.address, outcome.status,
            settings.number("markdown_min_characters"), settings.number("markdown_max_bytes"),
            settings.number("pdf_max_pages"), settings.number("pdf_max_characters"))
        return outcome
    return ask
