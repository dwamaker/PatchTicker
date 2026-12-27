"""The Message Batch behind its two settings. With `batch` off every Summary goes at once, and only the per-CVE lines go
by batch.

- The Summaries of the Incidents that are no candidates go by batch at half price, the cache an hour long: a batch
  goes when `batch_min` wait or the oldest was first seen `batch_wait_hours` ago, at most `batch_max` requests (and
  never past the platform's size), only Incidents first seen within `batch_days`. A candidate never waits for one; a
  number refusal's edit goes at once, at full price.
- A Summary of a batch that passed its checks has its review in a batch of reviews.
- Pending batches are kept in the store, each request with what its landing needs (the exact input, the basis, what
  the reply is checked against), and looked at every `batch_poll_seconds`. Each result of an ended batch lands as a
  reply asked at once does (`Summarizer.landed`): the same checks, an errored request a try; an expired or canceled
  one is no try and its Incident goes in a later batch. A result of an Incident worked meanwhile (stored, refused, in
  flight) is let go: the Incident keeps what it has. A review that errored or expired stores its Summary unreviewed. A
  lines result spends its round as a reply asked at once does, and so does an errored one (the platform's answer to
  that request); an expired or canceled one spends none.
- A batch is not sent again when the answer to its making was lost, as far as the platform lists it in the call's
  window. A send's requests are kept before its call, with no id yet, their custom ids carrying a mark made for that
  send alone; the batch's id is kept when the answer comes. A send whose answer never came (a stop while it was on its
  way, or a failure on the way back after the platform may have taken it) is held against the platform's own list of
  batches: a batch the store does not know, made in the call's window, that has ended and whose results name the
  send's requests is taken up and landed; one whose results name none is another use's of the key and never taken up.
  While one that may be the send's is still running, the send waits; when none may be, it is let go and its Incidents
  are due as before.

No write transaction is held while the platform is asked: each call goes through the runner's `ask`, as the titles
do, so the Summaries in flight keep landing and the sign of life keeps coming."""

import json
import secrets
from dataclasses import asdict, fields

from pipeline import reading
from pipeline.settings import DAY
from pipeline.store import stamp
from pipeline.summarizer import checks, due, lines
from pipeline.summarizer import model as models

TABLE = """
-- The requests of the pending Message Batches: what landing each result needs (kept, JSON). They go when their result
-- has landed; an Incident's go with it.
CREATE TABLE IF NOT EXISTS summary_batch (
    batch TEXT NOT NULL,    -- the platform's id; until its send is answered, UNSENT and the send's mark
    custom TEXT NOT NULL,   -- the request's id in the batch, the send's mark first
    address TEXT NOT NULL,  -- the Incident's
    kind TEXT NOT NULL,     -- summary, review or lines
    at REAL NOT NULL,       -- when the batch was sent
    kept TEXT NOT NULL,
    PRIMARY KEY (batch, custom)
);
"""
OVERHEAD = 200  # bytes a request adds to a batch's body past its parameters (its custom id, the JSON around it)
# not a setting: an estimate of the request format's own bytes, kept above the real ones so a batch never passes
# BATCH_BYTES
UNSENT = "unsent "  # the batch of a send not answered yet, its mark after it (taken: no id of the platform's so begins)


def kept(asked):
    """What a reply is checked against (`checks.Asked`), as JSON can keep it."""
    return {field.name: [asdict(m) for m in asked.mentions] if field.name == "mentions" else getattr(asked, field.name)
            for field in fields(asked)}


def unkept(data):
    """`kept`'s `checks.Asked` again: its tuples tuples, its Mentions Mentions."""
    return checks.Asked(**{name: tuple(reading.Mention(**m) for m in value) if name == "mentions"
                           else tuple(value) if isinstance(value, list) else value for name, value in data.items()})


class Capture:

    def __init__(self):
        self.requests = []

    def start(self, request):
        self.requests.append(request)


class Batches:
    def __init__(self, summarizer):
        self.summarizer = summarizer
        self.db = summarizer.store.db  # its table is made with the Summarizer's others (`tables`)
        self.rest = []  # the facts of the due Incidents that wait for a batch, in the order of `due.order`, at the last ranking
        self.polled = None  # when the pending batches were last looked at: at once after a start
        self.listed = None  # when the platform's list was last read for an unanswered send: at once after a start
        self.foreign = set()  # the batches of the list read and found another use's of the key

    def waiting(self):
        """The Incidents whose Summary or review waits in a pending batch: {an address: the kind}. Also with `batch`
        off: a batch left pending is paid for, and its results are read."""
        return dict(self.db.execute("SELECT address, kind FROM summary_batch WHERE kind <> 'lines'"))

    def unheld(self, ordered, now, covered):
        """The due Incidents in their order, those that wait for a batch left out: one whose review waits in a batch;
        one in a pending batch that is no candidate; and any other that is no candidate, unless a number refusal's
        edit is due. Those first seen within `batch_days` and not yet in a batch are the rest a batch is made of. With
        `batch` off only those in a batch left pending wait, and there is no rest."""
        s = self.summarizer
        self.rest = []
        waiting, since = self.waiting(), now - s.settings.number("batch_days") * DAY
        out = []
        for facts in ordered:
            if waiting.get(facts.address) == "review":
                continue
            if not s.settings.batch and facts.address not in waiting:
                out.append(facts)
            elif facts.address in s.edits or due.candidate(facts, s.kinds, now, s.settings.numbers, facts.address in covered):
                out.append(facts)
            elif facts.address not in waiting and facts.first_seen >= since:
                self.rest.append(facts)
        return out

    def work(self, now):
        """The ended batches collected, with both settings off too (one left pending is paid for); then, with `batch`
        on, a batch of the rest when one goes; then the per-CVE lines, by batch or, with `batch_lines` off, at once.
        First of all, a send not answered is looked for (`resolve`). True when it did something."""
        s = self.summarizer
        did = self.resolve(now)
        did |= s.may_ask() and self.collect(now)
        if s.settings.batch:
            did |= s.may_ask() and self.summaries(now)  # not into a budget, or an error, the step before found out
        if s.settings.batch_lines:
            return did | (s.may_ask() and self.lines())
        return did | (s.may_ask() and lines.work(s, self.lined()))

    def lined(self):
        """The Incidents whose per-CVE lines wait in a pending batch."""
        return {address for address, in self.db.execute("SELECT address FROM summary_batch WHERE kind = 'lines'")}

    # Sending.

    def send(self, kind, entries, forget=()):
        """One batch of `entries` [(a custom id, the Incident's address, its request, what landing it needs)] in one
        call. The requests are kept in the store before the call, the custom ids with a mark made for this send first
        and the batch UNSENT and the mark (`resolve` looks for one whose answer never comes); the batch's id when it
        comes, in one transaction with `forget` (requests of an earlier batch that this one takes over, (batch,
        custom) each). False when the platform gave no batch."""
        s = self.summarizer
        mark = secrets.token_hex(6)  # this send's alone: no batch of another use of the key names it
        entries = [(f"{mark}-{custom}", *rest) for custom, *rest in entries]
        call = models.Batch("batch", s.settings.number("request_timeout_seconds"),
                            tuple((custom, request) for custom, _, request, _ in entries), model=s.settings.model)
        asked = s.clock()
        with s.tables.writing():
            self.db.executemany("INSERT INTO summary_batch (batch, custom, address, kind, at, kept) VALUES (?, ?, ?, ?, ?, ?)",
                                [(UNSENT + mark, custom, address, kind, asked, json.dumps(data, ensure_ascii=False))
                                 for custom, address, _, data in entries])
        try:
            id = s.ask(call)
        except models.Failed as error:
            self.listed = None  # looked for at the next look, after error_wait_seconds
            s.failed(call, error, asked)
            return False
        s.answered()
        now = s.clock()
        with s.tables.writing():
            self.db.executemany("DELETE FROM summary_batch WHERE batch = ? AND custom = ?", forget)
            self.db.execute("UPDATE summary_batch SET batch = ? WHERE batch = ?", (id, UNSENT + mark))
        s.trail.write({"at": stamp(now), "batch": id, "kind": kind, "outcome": "created", "requests": len(entries),
                       "seconds": round(now - asked, 3), "incidents": [address for _, address, _, _ in entries]})
        return True

    def fits(self, entries, request):
        """Whether one more request leaves the batch within `batch_max` and the platform's size."""
        size = sum(models.size(one) + OVERHEAD for _, _, one, _ in entries) + models.size(request) + OVERHEAD
        return len(entries) < self.summarizer.settings.number("batch_max") and size <= models.BATCH_BYTES

    def summaries(self, now):
        """A batch of the rest, when one goes: `batch_min` wait, or the oldest was first seen `batch_wait_hours`
        ago. Each request is built as a request asked at once is (`Summarizer.start`), and kept with what its reply
        is checked against."""
        s = self.summarizer
        due, waiting = set(s.tables.unsummarized()), self.waiting()
        rest = [facts for facts in self.rest if facts.address in due and facts.address not in waiting
                and facts.address not in s.flying]
        if not rest or (len(rest) < s.settings.number("batch_min")
                        and now - min(facts.first_seen for facts in rest) < s.settings.number("batch_wait_hours") * 3600):
            return False
        entries = []
        for facts in rest:
            built = []
            if not s.start(now, facts.address, built.append):  # the budget ran out on a page sheet
                break
            if not built:  # dropped by the Processor a moment ago
                continue
            asked, candidates, checking, failure = s.flying.pop(facts.address)
            if not s.may_ask():  # a page sheet met an error: nothing is sent now, so no other request is built
                break
            if not self.fits(entries, built[0]):
                break
            document = self.db.execute("SELECT at FROM summary_document WHERE address = ?", (facts.address,)).fetchone()
            basis = self.db.execute("SELECT basis, incident FROM summary_asked WHERE address = ?", (facts.address,)).fetchone()
            entries.append((f"s{len(entries)}", facts.address, built[0], {
                "model": built[0].model, "asked": asked, "candidates": checks.listed(candidates), "checking": kept(checking),
                "failure": failure, "basis": basis and json.loads(basis[0]), "incident": basis and basis[1],
                "seen": [document and document[0], failure["tries"]]}))
        self.rest = []
        return bool(entries) and s.may_ask() and self.send("summary", entries)  # a page sheet may have found it out

    def lines(self):
        """A batch of the per-CVE lines of every stored group Summary that lacks them and has none pending, a round
        each, `lines_per_request` CVEs a request."""
        s = self.summarizer
        entries = []
        for facts, at, cves, own in lines.due(s, self.lined()):
            for chunk in lines.chunks(s, cves):
                request = lines.request(s, facts, chunk)
                if not self.fits(entries, request):
                    return self.send("lines", entries) if entries else False
                entries.append((f"l{len(entries)}", facts.address, request,
                                {"model": request.model, "at": at, "chunk": chunk, "own": own, "asked": s.clock()}))
        return bool(entries) and self.send("lines", entries)

    # Collecting.

    def collect(self, now):
        """Every `batch_poll_seconds` (at once after a start), each pending batch looked at; an ended one's results
        landed. A batch the platform no longer knows is let go, its Incidents due as before. A send not answered
        is `resolve`'s."""
        s = self.summarizer
        if self.polled is not None and now - self.polled < s.settings.number("batch_poll_seconds"):
            return False
        self.polled = now
        did = False
        for id, in self.db.execute("SELECT batch FROM summary_batch WHERE batch NOT LIKE ? GROUP BY batch"
                                   " ORDER BY min(at), batch", (UNSENT + "%",)).fetchall():
            call = models.Batch("results", s.settings.number("request_timeout_seconds"), id=id, model=s.settings.model)
            asked = s.clock()
            try:
                results = s.ask(call)
            except models.Failed as error:
                if not error.gone:
                    s.failed(call, error, asked)
                    return did
                with s.tables.writing():
                    self.db.execute("DELETE FROM summary_batch WHERE batch = ?", (id,))
                s.trail.write({"at": stamp(s.clock()), "batch": id, "outcome": "gone", "reason": s.cut(error)})
                did = True
                continue
            s.answered()
            if results is None:
                now = s.clock()
                s.trail.write({"at": stamp(now), "batch": id, "outcome": "running", "seconds": round(now - asked, 3)})
                continue
            self.land(id, results, round(s.clock() - asked, 3))
            did = True
            if not s.may_ask():  # the reviews it started met the budget out or an error: the next batch waits
                break
        return did

    def resolve(self, now):
        """Each send whose answer never came looked for in the platform's list (at once after a start or a failed
        send, then every `batch_poll_seconds`): a batch the store does not know, made from `batch_clock_slack_seconds`
        before the first such call to `request_timeout_seconds` and that slack after the last. One that has ended is
        read: when its results name a send's requests it is taken up (its id kept, the requests a review send takes
        over gone) and landed; when they name none it is not taken up (another use's of the key, or one of this
        program's landed before) and never read again. While one that may be a send's still runs the sends wait; when
        none may be, each is let go, its Incidents due as before. True when it did something."""
        s = self.summarizer
        sends = dict(self.db.execute("SELECT batch, min(at) FROM summary_batch WHERE batch LIKE ? GROUP BY batch",
                                     (UNSENT + "%",)).fetchall())
        if not sends or self.listed is not None and now - self.listed < s.settings.number("batch_poll_seconds"):
            return False
        self.listed = now
        slack, timeout = s.settings.number("batch_clock_slack_seconds"), s.settings.number("request_timeout_seconds")
        call = models.Batch("list", timeout, since=min(sends.values()) - slack, model=s.settings.model)
        asked = s.clock()
        try:
            listed = s.ask(call)
        except models.Failed as error:
            s.failed(call, error, asked)
            return False
        # No `answered`: the list answers for itself, not for the making that failed (its run of errors goes on).
        known = {id for id, in self.db.execute("SELECT DISTINCT batch FROM summary_batch")} | self.foreign
        last = max(sends.values()) + timeout + slack
        listed = [(id, ended) for id, made, ended in listed if made <= last and id not in known]
        named = {send: {custom for custom, in self.db.execute("SELECT custom FROM summary_batch WHERE batch = ?", (send,))}
                 for send in sends}
        did, running = False, False
        for id, ended in listed:
            if not ended:
                running = True
                continue
            call = models.Batch("results", timeout, id=id, model=s.settings.model)
            asked = s.clock()
            try:
                results = s.ask(call)
            except models.Failed as error:
                if not error.gone:
                    s.failed(call, error, asked)
                    return did
                self.foreign.add(id)  # its results are no more: nothing of it can land
                s.trail.write({"at": stamp(s.clock()), "batch": id, "outcome": "gone", "reason": s.cut(error)})
                continue
            s.answered()
            if results is None:  # it runs again by its own look
                running = True
                continue
            send = next((send for send, customs in named.items() if customs & results.keys()), None)
            if send is None:  # another use's of the key, or one of this program's landed before
                self.foreign.add(id)
                s.trail.write({"at": stamp(s.clock()), "batch": id, "outcome": "not taken up"})
                continue
            incidents = [address for address, in self.db.execute(
                "SELECT address FROM summary_batch WHERE batch = ? ORDER BY at, rowid", (send,))]
            with s.tables.writing():
                self.db.executemany("DELETE FROM summary_batch WHERE batch = ? AND custom = ?", self.db.execute(
                    "SELECT json_extract(kept, '$.over[0]'), json_extract(kept, '$.over[1]') FROM summary_batch"
                    " WHERE batch = ? AND kind = 'review'", (send,)).fetchall())
                self.db.execute("UPDATE summary_batch SET batch = ? WHERE batch = ?", (id, send))
            del named[send]
            s.trail.write({"at": stamp(s.clock()), "batch": id, "outcome": "taken up", "requests": len(incidents),
                           "incidents": incidents})
            self.land(id, results, round(s.clock() - asked, 3))
            did = True
            if not s.may_ask():  # the reviews it started met the budget out or an error: the rest at the next look
                return did
        for send in [] if running else named:  # no batch of the platform's may be its: the platform made none
            incidents = [address for address, in self.db.execute(
                "SELECT address FROM summary_batch WHERE batch = ? ORDER BY at, rowid", (send,))]
            with s.tables.writing():
                self.db.execute("DELETE FROM summary_batch WHERE batch = ?", (send,))
            s.trail.write({"at": stamp(s.clock()), "batch": None, "outcome": "not made", "incidents": incidents})
            did = True
        return did

    def forget(self, id, custom):
        with self.summarizer.tables.writing():
            self.db.execute("DELETE FROM summary_batch WHERE batch = ? AND custom = ?", (id, custom))

    def unchanged(self, address, data):
        """The Incident was not worked since its request was built: the same Incident at the address (the Processor's
        id, kept with the request: `flight` writes the id of now), the same stored Summary, the same tries, and a
        Summary still due (a hold changes neither the Summary's time nor the tries)."""
        held = self.db.execute("SELECT id FROM incident WHERE address = ?", (address,)).fetchone()
        document = self.db.execute("SELECT at FROM summary_document WHERE address = ?", (address,)).fetchone()
        failure = self.summarizer.tables.failure(address)
        return (held is not None and held[0] == data.get("incident")
                and [document and document[0], failure["tries"] if failure else 0] == data["seen"]
                and (document is None or self.summarizer.tables.due_again(address)))

    def flight(self, address, data):
        """What a request in flight keeps (`Summarizer.flying`), from what was kept; the same event's candidates as
        they were listed."""
        s = self.summarizer
        s.tables.asked(address, data["basis"]) if data["basis"] is not None else None
        return data["asked"], data["candidates"], unkept(data["checking"]), data["failure"]

    def land(self, id, results, seconds):
        """The results of an ended batch (`seconds`: how long the call for them took), each landed as a reply asked
        at once (a request with no result: as one expired). Each request goes from the store when its result has
        landed (a lines request in the transaction that adds its lines), so that a stop lands none twice; a
        Summary whose review a landing started goes there only with the batch of reviews that takes it over, and
        has its line then: when that batch is not given, it lands again at the next look, and no group follows."""
        s = self.summarizer
        landed, dropped, reviews, spent = 0, [], [], set()
        over = {tuple(row) for row in self.db.execute(
            "SELECT json_extract(kept, '$.over[0]'), json_extract(kept, '$.over[1]') FROM summary_batch"
            " WHERE batch LIKE ? AND kind = 'review'", (UNSENT + "%",))}
        for custom, address, kind, data in self.db.execute(
                "SELECT custom, address, kind, kept FROM summary_batch WHERE batch = ? ORDER BY at, rowid", (id,)).fetchall():
            if (id, custom) in over:  # taken over by a send of reviews not answered: landed again only if it is let go
                continue
            data, result = json.loads(data), results.get(custom)
            if kind == "lines":
                landed += self.lines_landed(id, custom, address, data, result, spent)
                continue
            if address in s.flying or not self.unchanged(address, data):
                dropped.append(address)
                self.forget(id, custom)
                continue
            if kind == "review":
                self.review_landed(address, data, result)
                landed += 1
            elif result is not None:  # an expired Summary: no try, its Incident goes in a later batch
                review = self.summary_landed(address, data, result)
                landed += 1
                if review:  # it goes from the store with the batch of reviews that takes it over
                    reviews.append((custom, address, review[0], data, review[1]))
                    continue
            self.forget(id, custom)
        s.trail.write({"at": stamp(s.clock()), "batch": id, "outcome": "ended", "seconds": seconds,
                       "results": len(results), "landed": landed, "dropped": dropped})
        while reviews:  # in batches within `batch_max` and the platform's size, as every batch
            group = []
            while reviews and (not group or self.fits([one[1] for one in group], reviews[0][2])):
                custom, address, request, data, line = reviews.pop(0)
                # `over`: the Summary's request it takes over, landed no more while this send is not answered
                group.append((custom, (f"v{len(group)}", address, request, data | {"over": [id, custom]}), line))
            if not self.send("review", [entry for _, entry, _ in group], [(id, custom) for custom, _, _ in group]):
                break
            for _, _, line in group:
                s.trail.write(line)

    def summary_landed(self, address, data, result):
        """A Summary's result landed."""
        s = self.summarizer
        s.flying[address] = self.flight(address, data)
        if not s.settings.batch:  # one left pending: its review goes at once, by no batch
            s.landed(models.Request("summary", address, data["model"], "", 0, 0, (), {}, ""), result)
            return None
        model, s.model, lines = s.model, Capture(), []
        s.to_review = lines.append
        try:
            s.landed(models.Request("summary", address, data["model"], "", 0, 0, (), {}, ""), result)
        finally:
            captured, s.model, s.to_review = s.model.requests, model, s.trail.write
        if not captured:
            return None
        s.flying.pop(address)
        checked, line, started = s.reviewing.pop(address)
        data |= {"checked": {"summary": checked.summary, "soft": checked.soft, "words": checked.words}, "line": line,
                 "started": started, "kind": captured[0].kind}
        return captured[0], lines[0]

    def review_landed(self, address, data, result):
        """A review's result landed as a review asked at once; one that errored or expired stores its Summary unreviewed."""
        s = self.summarizer
        flight, checked = self.flight(address, data), checks.Checked(**data["checked"])
        if isinstance(result, models.Reply):
            s.flying[address] = flight
            s.reviewing[address] = (checked, data["line"], data["started"])
            s.landed(models.Request(data.get("kind", "review"), address, data["model"], "", 0, 0, (), {}, ""), result)
            return
        kind = data.get("kind", "review")
        data["line"]["unreviewed"] = s.cut(f"its {kind} {'expired' if result is None else result}")
        s.keep(address, checked, flight[2], flight[1], data["line"], s.clock())

    def lines_landed(self, id, custom, address, data, result, spent):
        """A lines result added to the stored Summary it was asked for, as a reply asked at once is; none when that
        Summary changed meanwhile, or the request expired (an errored result is the platform's answer: its round is
        spent, as a refused reply's). 1 when it landed. The request goes from the store with the write that spends
        its round and adds its lines: a stop before it lands the result again, a stop after it never."""
        s = self.summarizer
        facts = s.facts(address) if result is not None else None
        if facts is None or not self.db.execute("SELECT 1 FROM summary_document WHERE address = ? AND at = ?",
                                                (address, data["at"])).fetchone():
            self.forget(id, custom)
            return 0
        reply = result if isinstance(result, models.Reply) else None
        lines.take(s, facts, data["at"], data["chunk"], data["own"], reply,
                   "" if reply else str(result) if result.errored and not result.too_long else f"request rejected: {result}",
                   data["asked"], address in spent, forget=(id, custom))
        spent.add(address)
        return 1
