"""The Summarizer's loop: the next Incident the Processor holds with no Summary, one request for its Summary, the
Summary stored with its row for the Processor. No cycle; no write transaction is open while the model is asked.

Requests go out through the Model's `start` and come back through `ended`, on the loop's own thread: up to
`summaries_at_once` Summaries in flight at once, each landing in a short transaction of its own, the sign of life said
between. A refused reply is a try: its next request is a new start. With `batch` on, the Incidents that are no
candidates go by Message Batch. The Processor's marks wake an Incident; its stored basis tells whether a Summary is
due again."""

import dataclasses
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from pipeline import advisory, document, github, inputs, picking, reading, records, sonicwall, watch
from pipeline.document import SITE_TIME  # a time in a stored Summary, as the site reads it
from pipeline.pacing import host_of
from pipeline.products import Known, libraries, library_by
from pipeline.settings import DAY, Settings, SettingsError
from pipeline.store import SUMMARIZER, Store, stamp
from pipeline.summarizer import (attacks, batch, bilingual_runner, checks, due, judging, lines, naming,
                                 passing, repairs, review, sheets, soft)
from pipeline.summarizer import model as models
from pipeline.handkept import listed, lists
from pipeline.summarizer.tables import Tables
from pipeline.trail import Trail

ALERT_CHARS = 200  # of an error's text in an alert: no request, nothing stored
# not a setting: a cut of an alert's text only, nothing asked or stored (pipeline/settings.py, the cuts' rule)


class Stopped(Exception):
    """The service was told to stop while a request was waited for: the request goes as at any restart."""
TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "summary.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "summary.schema.json").read_text("utf-8"))


def sent(schema):
    """The Summary's reply form as it is sent: `ko` and `en`, one form, as one definition named twice. Written out twice,
    the platform takes the form only without the two tags (`widely_used`, `exploited_cves`): 400 "The compiled grammar
    is too large". A reply is checked against the form as the file writes it (`checks.shape` reads no reference)."""
    told = schema["properties"]["ko"]
    if told != schema["properties"]["en"]:
        raise ValueError("the reply form's ko and en differ: they are sent as one definition")
    named = {"$ref": "#/$defs/told"}
    return schema | {"properties": schema["properties"] | {"ko": named, "en": named}, "$defs": {"told": told}}


SENT = sent(SCHEMA)
# Sent after the instructions, not cached, for an Incident of more than one CVE.
GROUP_INSTRUCTIONS = (TEXTS / "group.txt").read_text("utf-8")
# The same for the quick titles' request.
TITLE_INSTRUCTIONS = (TEXTS / "titles.txt").read_text("utf-8")
TITLE_SCHEMA = json.loads((TEXTS / "titles.schema.json").read_text("utf-8"))
KEY = "FETCHER_ANTHROPIC_API_KEY"  # the environment variable with the API key, named as the Fetcher's keys are
# The probe: the smallest request that shows the platform takes money again.
PROBE = ((("Answer with the JSON object only.", False),), {"type": "object", "properties": {"ok": {"type": "boolean"}},
                                                          "required": ["ok"], "additionalProperties": False}, "Say ok.")


class Summarizer:
    def __init__(self, settings, store, trail, clock, model, unreadable=(), known=None, vendors=None, news_hosts=(),
                 cnas=None, listed=None, distributions=()):
        self.settings, self.store, self.trail, self.clock, self.model = settings, store, trail, clock, model
        self.unreadable = unreadable  # the hosts whose pages are never named (their subdomains too)
        self.news_hosts = news_hosts  # the hosts whose every page is news (their subdomains too)
        self.known = known or Known()  # the well-known products, a step of the order
        self.listed = listed or Known()  # the list that decides `library` before the model (`products.libraries`)
        self.distributions = distributions  # the Linux distributions' names: their products off that list are left out
        self.vendors = vendors or {}  # the known vendors, key: name (the hand-kept list beside the settings)
        self.led_by = led_by(self.vendors)
        # The product table (`naming`): read from every held Incident's document as made, kept as it was last read.
        self.rules = naming.Rules(self.known.ids, frozenset(self.vendors), self.led_by, settings.number("co_listed_max"))
        self.names, self.inputs, self.renamed = None, None, False  # inputs: {an address: what the table reads of it}
        self.board = set()  # the Processor's Board the table was read over
        self.cnas = cnas or records.NO_CNAS  # the coordinators and CNAs under another name (the hand-kept list)
        # A Summary's request in flight: its Incident's address -> (when it was asked, its same-event candidates, what
        # its reply is checked against, its failure so far).
        self.flying = {}
        self.bilingual = {}  # of the writer v3's in flight, beside `flying`: its address -> `bilingual_runner.Written`
        self.waiting = {}  # its drafts whose mend waits to be asked (again): an address -> (its flight, its `Written`)
        self.resumed = settings.summary_writer != "v3"  # once a start, and after a budget pause: the kept drafts' mends go first
        self.edits = {}  # a number refusal's (input, reply), the reply sent back with its next try (memory only)
        self.stop = None  # the service's: set, a wait for a request ends (`Stopped`)
        self.reviewing = {}  # a checked Summary whose review is in flight: its address -> (it, its log line, asked at)
        self.to_review = trail.write  # where its Summary's line goes then
        self.queue, self.ranked = [], None  # the due Incidents in the order they go out; the last mark then
        self.ranked_at = float("-inf")  # when they were ranked
        self.tables = Tables(store)
        self.tables.no_key(model is None)
        self.kinds = {name: source["kind"] for name, source in settings.sources.items()}  # a Source's name: its kind
        self.indexes = {name: source["address"] for name, source in settings.sources.items()
                        if source["reader"] == "nuclei"}  # the Nuclei templates' index
        self.notices = [name for name, kind in self.kinds.items() if kind == "notice"]  # whose items are judged
        self.written = [name for name, kind in self.kinds.items() if kind in passing.KINDS]  # judged in passing
        self.said = self.began = None  # when it last said it was alive; when it first did, since this start
        self.errors, self.retry_at = 0, 0  # other errors of the platform in a row; none is asked before this time
        self.told_no_key = False
        self.rechecked = False
        self.served_all = False  # once a start, every Incident's document: an edit of the hand-kept lists reaches them
        self.passed = set()  # the Incidents that could not be read at their last reading
        self.passed_said = float("-inf")  # when the operator last heard of one
        self.batches = batch.Batches(self)  # with `batch` or `batch_lines` on

    def close(self):
        self.store.close()

    def cut(self, reason):
        """A reason as it is kept (in the log, with a failure) and sent back with the next try: its first
        `reason_chars` characters."""
        return str(reason)[:self.settings.number("reason_chars")]

    def facts(self, address):
        """The facts of one Incident (`reading.incident`), or None when the Processor holds none or they cannot be read:
        a record of a form nobody foresaw is said once with why and passed over, so that one Incident never stops the
        loop. The store's own failure is no such thing and goes up."""
        try:
            found = reading.incident(self.store.db, address, self.kinds, self.settings.numbers, self.vendors,
                                     self.news_hosts, self.cnas, indexes=self.indexes, unreadable=self.unreadable)
        except sqlite3.Error:
            raise
        except Exception as error:
            if address not in self.passed:
                self.passed.add(address)
                now, reason = self.clock(), f"{type(error).__name__}: {error}"
                self.trail.write({"at": stamp(now), "incident": address, "outcome": "unreadable",
                                  "reason": self.cut(reason)})
                # shortcut: one passed over inside the period has its line only and no alert of its own, until
                # another is passed over after it; an alert at the period's end if operators miss such ones.
                if now - self.passed_said >= self.settings.number("alert_repeat_seconds"):
                    self.passed_said, count = now, len(self.passed)
                    self.trail.alert(now, f"summarizer: {count} Incident{'s' if count > 1 else ''} cannot be read and"
                                          f" {'are' if count > 1 else 'is'} passed over; the last: {address}:"
                                          f" {reason[:ALERT_CHARS]}")
            return None
        self.passed.discard(address)
        return found

    def alive(self):
        """Says it is alive when that is due. Never inside a transaction."""
        now = self.clock()
        if self.said is None or now - self.said >= self.settings.number("alive_every_seconds"):
            self.store.alive(SUMMARIZER, now)
            self.began = now if self.began is None else self.began
            self.said = now
            watch.others(SUMMARIZER, self.store, self.settings, self.trail, now, self.began)  # the three others
        return now

    def titles(self, addresses):
        """One request for the quick titles of these Incidents, in this order. A reply cut at its limit
        (`max_tokens_titles`) is asked again in two halves, down to one Incident; an unreadable reply, or a title it
        leaves out, is a try of each title that did not come, asked again until `max_tries` and then given up. False when the platform gave no reply
        (see `failed`)."""
        facts = [one for one in map(self.facts, addresses) if one]
        addresses = [one.address for one in facts]  # one dropped a moment ago, or passed over, is not asked
        if not addresses:
            return True
        settings = self.settings
        request = models.Request("titles", addresses[0], settings.model, settings.effort, settings.number("max_tokens_titles"),
                                 settings.number("request_timeout_seconds"), ((TITLE_INSTRUCTIONS, True),), TITLE_SCHEMA,
                                 inputs.titles(facts, settings.numbers))
        asked = self.clock()
        try:
            reply = self.ask(request)
        except models.Failed as error:
            if not error.too_long:
                return self.failed(request, error, asked)
            # Too long for the platform: asking the same again cannot help, and it is no error to wait out. Halved as
            # a cut reply is; of one Incident it is a try of its title.
            now = self.clock()
            self.trail.write({"at": stamp(now), "request": request.kind, "incidents": addresses, "model": request.model,
                              "seconds": round(now - asked, 3), "outcome": "too long", "reason": self.cut(error)})
            if len(addresses) > 1:
                half = len(addresses) // 2
                return self.titles(addresses[:half]) and self.titles(addresses[half:])
            self.tables.fail_titles(addresses, self.cut(error), now, settings.number("max_tries"))
            return True
        self.answered()
        now = self.clock()
        line = {"at": stamp(now), "request": request.kind, "incidents": addresses, "model": request.model,
                **sheets.usage(reply), "seconds": round(now - asked, 3)}
        try:
            own = {one.address: (inputs.title_line(one, settings.numbers), one.products) for one in facts}
            given, left = checks.titles(reply, TITLE_SCHEMA, {a: own.get(a, ("", [])) for a in addresses})
        except checks.Refused as error:
            cut = reply.stop == "max_tokens" and len(addresses) > 1
            line |= {"outcome": "cut" if cut else "refused", "reason": self.cut(error)}
            if not cut:
                self.tables.fail_titles(addresses, self.cut(error), now, settings.number("max_tries"))
        else:
            if given:
                at = datetime.fromtimestamp(now, timezone.utc).strftime(SITE_TIME)
                self.tables.keep_titles({address: document | {"at": at} for address, document in given.items()}, now)
            sent = {}  # each title's item as the reply gave it (the first of an id, as the check reads it)
            for item in json.loads(reply.text)["items"]:
                sent.setdefault(item["id"], json.dumps(item, ensure_ascii=False))
            for address, why in left.items():
                self.tables.fail_titles([address], why, now, settings.number("max_tries"), sent.get(address))
            line |= {"outcome": "stored", "stored": len(given), "left_out": list(left)}
        self.trail.write(line)
        if line["outcome"] == "stored":  # a line per title, stored or left out with why
            for address in addresses:
                self.trail.write({"at": stamp(now), "title": address} | (
                    {"outcome": "stored"} if address in given else {"outcome": "left out", "reason": left[address]}))
        if line["outcome"] == "cut":
            half = len(addresses) // 2
            return self.titles(addresses[:half]) and self.titles(addresses[half:])
        return True

    def work(self):
        """One step (`step`), then the documents that are due (`serve_due`)."""
        going = self.step()
        self.serve_due()
        return going

    def step(self):
        """One step: lands a Summary's request that ended; then titles the next Incidents whose Summary was given up
        for good and that have no title (one request, `Tables.untitled`), and starts the Summaries of the next due Incidents, candidates first, up to
        `summaries_at_once` in flight. False when nothing is in flight and nothing is to do, or nothing may be asked
        now (no key, the budget out, an error being waited out)."""
        now = self.alive()
        self.forget_gone()  # the rows of an Incident the Processor dropped or put into another go
        self.tables.prune_judging(now - self.settings.number("keep_days") * DAY)
        if not self.rechecked:  # once a start: a Summary stored since was checked by the same rule as it was stored
            self.rechecked = self.recheck(now)
        if not self.served_all:
            self.served_all = self.serve_all(now)
        self.name(now)  # asks the model nothing: before the key, the pause and the wait, and before any request
        if self.model is None:  # no key
            if not self.told_no_key:
                self.told_no_key = True
                self.trail.event(now, "no API key", variable=KEY)
                self.trail.alert(now, f"summarizer: the API key is missing ({KEY}); nothing is summarized until it"
                                      " is set and the service started again")  # the variable's name, never a value
            self.look(now)  # asks nothing: the marks are read, and the documents follow them, with no key too
            return False
        if self.flying:
            ended = self.model.ended(self.settings.number("idle_seconds"))
            if ended is not None:
                self.landed(*ended)
                # A landing that found its address started again leaves the old Incident's rows (its title, its
                # naming): they go before this step asks anything, or the new one is asked on them and asked again.
                self.forget_gone()
            now = self.clock()
        self.look(now)  # the marks wake, the basis decides: after a landing, before any request
        bilingual_runner.ask_waiting(self)
        probe_at = self.tables.probe_at()
        if probe_at is not None:  # the budget is out: what is in flight lands, then only the probe, when it is due
            return bool(self.flying) or probe_at <= now and self.probe(now)
        if now < self.retry_at:
            return bool(self.flying)
        if not self.resumed:
            self.resumed = True
            bilingual_runner.resume(self, now)
        count = self.settings.number("titles_per_request")
        untitled = [one for one in self.tables.untitled(count + len(self.passed)) if one not in self.passed][:count]
        # One titles request (of Summaries given up only), then the Summaries in the same step: titles never hold a
        # Summary back.
        titled = bool(untitled)
        if titled:
            if not self.titles(untitled):
                return bool(self.flying)
            now = self.clock()
        # Asked before each request: one that came back with the budget out or an error is followed by none.
        while len(self.flying) < self.settings.number("summaries_at_once") and self.may_ask():
            if not self.start(now):  # none due: the per-CVE lines of a stored group Summary
                if not self.may_ask():  # or a page sheet found the budget out
                    break
                return self.batches.work(now) or titled or bool(self.flying)
        return titled or bool(self.flying)

    def may_ask(self):
        """Whether the model may be asked now: the budget is not out, and no error is being waited out."""
        return self.tables.probe_at() is None and self.clock() >= self.retry_at

    def start(self, now, address=None, send=None):
        """Starts the Summary's request of the next due Incident (or of `address`, a re-summary asked by hand); False
        when none is due. The basis it is built from is kept, to be the Summary's when it is stored or held. A try:
        the input, the same event's candidates, then what the last refused try got wrong; `max_tokens_retry` once a
        reply was cut, or past `retry_limit_pages` pages; a number refusal's reply is sent back to be edited. `send`:
        where the request goes instead of the model. With the writer v3 the input alone goes on (`bilingual_runner`)."""
        by_hand = address is not None and send is None
        address = address or self.next(now)
        if address is None:
            return False
        settings = self.settings
        facts = self.facts(address)
        # Before the sheets: no sheet is paid for a page demoted or lowered now.
        if facts is not None and (settings.judge_notices or settings.judge_passing):
            if settings.judge_notices:
                if not judging.judge(self, address, facts):  # the platform gave no reply: it waits, asks no more
                    self.queue = []
                    return False
                if self.tables.unjudged(address, self.notices):
                    return True  # a try failed: the item has no verdict yet, and the Summary waits for it
            if settings.judge_passing:
                if not passing.judge(self, address, facts):
                    self.queue = []
                    return False
                if passing.unweighed(self, facts):
                    return True
            lowered = facts.passing
            facts = self.facts(address)  # with the judgments
            # The Summary goes on with a discussion read as one; the Processor separates it afterwards.
            if facts is not None and not by_hand:
                # A pair lowered now may be what made it a candidate: it goes back into the order, ranked again.
                if send is None and facts.passing - lowered:
                    self.ranked = None
                    return True
                stored, words = self.tables.stored(address)
                if stored and not due.again(facts, self.tables.merged(address), self.tables.basis(address), stored,
                                            words, settings.number("max_summaries"), not self.tables.shown(address)):
                    self.tables.looked(address, False)
                    return True
                facts, named = self.name_pages(address, now)
                if named:
                    return True  # it waits for the answers of the pages named now, as for any named page
        if facts is not None and not sheets.fill(self, facts):  # the budget ran out on a page sheet: it waits
            self.queue = []
            return False
        facts = facts and self.facts(address)  # with the sheets made, and their scores
        if facts is None:  # dropped by the Processor a moment ago
            return True
        self.serve(address, facts)  # a page sheet's raise, an advisory page named for it that arrived since
        self.tables.references(facts.references)  # what it read of its records, before the model is asked
        bounds = facts.bounds
        text = inputs.summary(facts, settings.numbers, sheets.text(facts, settings.numbers, bounds))
        # The same event's candidates go after the input, never inside it: a reply is checked against the input alone.
        # Those with a CVE by an eligible name of theirs standing in this input.
        chars, cves = settings.number("same_event_address_chars"), settings.number("same_event_cve_candidates")
        candidates = dict(self.tables.candidates(
            address, now - settings.number("same_event_days") * DAY, settings.number("same_event_candidates"), chars,
            (lambda recent: checks.offered(text, recent, chars, cves, self.led_by)) if cves else None))
        stored, words = self.tables.stored(address)
        v3 = settings.summary_writer == "v3"
        draft = self.tables.kept_draft(address) if v3 else None  # before the row of this request takes its place
        self.tables.asked(address, due.basis(facts, self.tables.merged(address), self.tables.basis(address), stored), draft)
        failure = self.tables.failure(address) or {"tries": 0, "reason": "", "cut": 0}
        last = failure["tries"] + 1 >= settings.number("max_tries")
        # The list first, the model second: read of the products its CVE records give, a distribution's left out when
        # not on the list; any other product off it leaves `library` to the model.
        by, list_group, on_list = library_by(self.listed, facts.recorded.items(), self.distributions)
        asked = checks.Asked(text, tuple(m.url for m in facts.mentions), bounds, checks.own_text(facts, words), stored,
                             carry=last or failure["reason"].startswith(checks.LOST_FIX), mentions=tuple(facts.mentions),
                             first=not failure["tries"], told=failure["reason"], products=tuple(facts.recorded.values()),
                             library_by=by, listed=list_group, ids=tuple(facts.recorded),
                             unseen=not self.tables.shown(address),
                             **({} if v3 else sheets.asked(facts, settings.numbers, bounds, text)))
        if v3:
            return bilingual_runner.start(self, address, facts, text, (self.clock(), candidates, asked, failure), draft)
        pages = sum(1 for found in inputs.SOURCE_RE.finditer(text) if found[1])
        group = len(facts.cves) > 1  # the group's instructions and its limit from the first try
        limit = settings.number("max_tokens_group" if group else "max_tokens_retry"
                                if failure["cut"] or pages > settings.number("retry_limit_pages") else "max_tokens")
        # The must-carry list starts the note on every try. The refused reply is sent back to be edited only on the
        # input it was a reply to.
        edited, edit = self.edits.pop(address, (None, None))
        note = "\n\n".join(part for part in (soft.carry_note(asked.must), soft.list_note(list_group, on_list),
                                               checks.retry(failure["reason"], text, edit if edited == text else None,
                                                            (failure.get("draft") or {}).get("summary"), list_group,
                                                            self.soft_refused(address, failure))) if part)
        self.flying[address] = (self.clock(), candidates, asked, failure)
        (send or self.model.start)(models.Request("summary", address, settings.model, settings.effort, limit,
                                        settings.number("request_timeout_seconds"),
                                        ((INSTRUCTIONS, True), *(((GROUP_INSTRUCTIONS, False),) if group else ())), SENT,
                                        "\n\n".join(part for part in (text, inputs.same_event(candidates.items(), settings.numbers), note)
                                                     if part)))
        return True

    def next(self, now):
        """The next due Incident not in flight, in the order of `due.order`; ranked again when the order runs out or
        was told stale (`ranked` None: a refused candidate, a look that found one due again), and when the Processor
        marked a change since, once `rank_again_seconds` have passed since the last ranking."""
        mark = self.tables.last_mark()
        if not self.queue or mark != self.ranked and (
                self.ranked is None or now - self.ranked_at >= self.settings.number("rank_again_seconds")):
            ready = [facts for facts in (self.facts(address)
                                         for address in self.tables.unsummarized() if address not in self.flying)
                     if facts]
            covered = self.tables.covered()
            self.queue = [facts.address for facts in self.batches.unheld(due.order(  # less those a batch takes
                ready, self.kinds, now, self.settings.numbers, self.known,
                self.tables.documents([facts.address for facts in ready]), covered), now, covered)]
            self.ranked, self.ranked_at = mark, now
        while self.queue:
            address = self.queue.pop(0)
            if address not in self.flying and address not in self.waiting:
                return address
        return None

    def look(self, now):
        """Reads the Processor's marks after its place, and looks at each Incident they woke: whether its Summary is
        due again is told by its stored basis, never by the mark, so a mark the rule does not name costs this look and
        no request. One in flight is looked at once it has landed. The pages it has come to hold since its last
        naming are named (a page its record cites now, the sheets' pages of one now at their gate). One given up with
        no Summary stored is tried once more when its facts change so (`due.retry`), named among the due. One log line
        per look."""
        marks, looked, again, waiting = self.tables.wake(), [], [], self.batches.waiting()
        for address in self.tables.woken():
            if address in self.flying or address in waiting or address in self.waiting:  # in a batch: as in flight
                continue
            stored, words = self.tables.stored(address)
            facts, named = self.name_pages(address, now)  # a mark may bring a page, or bring it to the sheets' gate
            self.serve(address, facts)
            # none stored: its first Summary is asked as every first one, not due again
            due_now = bool(stored and facts) and due.again(facts, self.tables.merged(address), self.tables.basis(address),
                                                           stored, words, self.settings.number("max_summaries"),
                                                           not self.tables.shown(address))
            # given up with none stored: tried once more when its facts change so
            retry = bool(not stored and facts) and due.retry(facts, self.tables.merged(address),
                                                             self.tables.asked_basis(address), self.tables.failure(address),
                                                             self.settings.number("max_tries"))
            if retry:
                self.tables.retry(address)
            for page in self.tables.looked(address, due_now, named):
                self.trail.write({"at": stamp(now), "named": page, "incident": address})
            looked.append(address)
            again += [address] if due_now or retry else []
        if again:  # the order is ranked again: one a stored draft woke has no mark of the Processor's to tell it
            self.ranked = None
        if marks or looked:
            self.trail.write({"at": stamp(now), "marks": marks, "looked": looked, "due": again})
        self.tables.clear_marks()  # what the looks reflected, once the Publisher has read it too

    def ask(self, request):
        """One request asked while the Summaries in flight go on landing and the sign of life keeps coming: its
        reply, or its `Failed` raised."""
        self.model.start(request)
        while True:
            ended = self.model.ended(self.settings.number("idle_seconds"))
            self.alive()
            if ended is None:
                if self.stop is not None and self.stop.is_set():
                    raise Stopped
                continue
            asked, outcome = ended
            if asked is not request:
                self.landed(asked, outcome)
                self.forget_gone()  # as after a landing in `work`: before the step asks anything more
            elif isinstance(outcome, models.Failed):
                raise outcome
            else:
                return outcome

    def landed(self, request, reply):
        """What came of a Summary's request: the Summary stored with its row, or the refused try kept, each in one short
        transaction; or the platform's failure, waited out. At `max_tries` the Incident is given up with one alert,
        unless the last try failed a conflict and the stored Summary is sound: then that one is held, quietly. A
        re-summary refused by a hard check never replaces the stored Summary; a soft draft kept from an earlier try is
        stored on the last try, also over one. A Summary with no problem, not on its last try, is reviewed first; one
        of the writer v3 never is (`bilingual_runner`)."""
        if request.kind == "review":
            return review.landed(self, request, reply)
        if request.kind == "mend":
            return bilingual_runner.mend_landed(self, request, reply)
        address = request.incident
        asked, candidates, checking, failure = flight = self.flying.pop(address)
        written = self.bilingual.pop(address, None)
        reply = bilingual_runner.whole(reply) if written else reply
        settings = self.settings
        now = self.clock()
        tries = failure["tries"] + 1
        last = tries >= settings.number("max_tries")
        line = {"at": stamp(now), "request": request.kind, "incident": address, "model": request.model}
        if isinstance(reply, models.Failed) and not (reply.too_long or reply.errored):
            self.queue = []  # due again: ranked with the rest
            return self.failed(request, reply, asked)
        if not self.tables.asked_now(address):
            # The Processor dropped the Incident, put it into another or started its address again while it was
            # asked: nothing is checked, stored, counted, reviewed or alerted.
            self.trail.write(line | {"outcome": "dropped"})
            return True
        try:
            if isinstance(reply, models.Failed):  # too long, or errored in a batch: a try
                line["seconds"] = round(now - asked, 3)
                raise checks.Refused(str(reply) if reply.errored else f"request rejected: {reply}")
            self.answered()
            # Kept before the reply is read, so a refused reply keeps it too.
            self.tables.keep_advisory(address, advisory.advisory_scores(checking.text, checks.input_cves(checking.text),
                                                                        settings.numbers))
            line |= sheets.usage(reply) | {"seconds": round(now - asked, 3)}
            try:
                checked = (bilingual_runner.draft_landed(self, address, written, reply, line, flight) if written else
                           checks.summary(reply, SCHEMA, checking, {**settings.numbers, **settings.words}))
            except (checks.Refused, sqlite3.Error, OSError):
                raise
            except Exception as error:  # what no check foresaw: a refused try
                raise checks.Refused(checks.unforeseen(error)) from None
            if written:
                return checked is None or self.keep(address, checked, checking, candidates, line, now)  # None: its mend is asked
            checked, reply = self.merged(address, failure, reply, checking, checked, settings, line)
            if found := soft.easy_view_words(checked.summary):
                line["easy_view_words"] = [list(pair) for pair in found]
        except checks.Refused as error:
            return self.refused(address, error, reply, line, flight, now)
        # Soft problems cost a try with the draft kept; on the last try the draft is stored and the log names them.
        if checked.soft:
            problem = self.cut("; ".join(checked.soft))
            if not last:
                kept = self.tables.fail(address, tries, problem, failure["cut"], False, now,
                                        self.draft(address, checked.summary, checked.words, problem, candidates),
                                        reply.text)
                self.trail.write(line | ({"outcome": "refused", "soft": True, "tries": tries, "reason": problem}
                                         if kept else {"outcome": "dropped"}))
                self.rank_refused(address, now) if kept else None
                return True
            line["kept"] = problem
        elif not last and review.start(self, address, checked, checking, line, (asked, candidates, checking, failure)):
            return True
        return self.keep(address, checked, checking, candidates, line, now,
                         earlier=(failure.get("draft") or {}).get("summary"))

    def refused(self, address, error, reply, line, flight, now):
        """A refused try kept (`checks.Refused`), or, at `max_tries`, what is stored, held or given up instead.
        `reply`: what the try got, a `Reply`, a `Failed` or None; `flight`: what `flying` held of it."""
        _, candidates, checking, failure = flight
        tries, reason = failure["tries"] + 1, self.cut(error)
        last = tries >= self.settings.number("max_tries")
        line |= {"outcome": "refused", "tries": tries, "reason": reason, "where": error.where}
        # A draft with only soft problems beats nothing: stored when the last try fails, also over a stored Summary,
        # since it passed every hard check.
        draft = last and failure.get("draft")
        if draft:
            if draft.get("basis") is not None:  # its own try's candidates (and its basis: `keep`), not this try's
                candidates = draft["candidates"]
            line["kept"] = self.cut(draft["problem"])
            # What came between the tries is looked at once it is stored (`stale`).
            return self.keep(address, checks.Checked(draft["summary"], [draft["problem"]], draft["words"]), checking,
                             candidates, line, now, draft, draft["summary"])
        if last and error.conflict and checks.sound(checking.stored, checking.bounds, checking.own):
            self.trail.write(line | {"outcome": "held" if self.tables.hold(address) else "dropped"})
            return True
        if not self.tables.fail(address, tries, reason, failure["cut"] or error.cut, last, now,
                                refused=reply.text if isinstance(reply, models.Reply) else None):
            self.trail.write(line | {"outcome": "dropped"})
            return True
        if last:
            self.trail.write(line | {"given_up": True})
            self.trail.alert(now, f"summarizer: {address} given up after {tries} tries: {reason[:ALERT_CHARS]}")
            return True
        self.trail.write(line)
        if error.edit is not None:  # sent back at once, the same input, to be edited
            self.edits[address] = (checking.text, error.edit)
            self.queue.insert(0, address)
        else:
            self.rank_refused(address, now)
        return True

    def soft_refused(self, address, failure):
        """The last refused try's reply as it came, when that refusal was soft (its draft's problem is the reason), else
        None. A review's refusal keeps no reply as it came: its checked draft."""
        draft = failure.get("draft")
        if not draft or draft.get("problem") != failure.get("reason"):
            return None
        try:
            return json.loads(self.tables.refused(address) or "null") or draft["summary"]
        except ValueError:
            return draft["summary"]

    def merged(self, address, failure, reply, checking, checked, settings, line):
        """The new reply with every field the last soft refusal did not name kept from the refused reply, checked as any
        reply, when it passes every check the whole new reply passes; else `checked` (the whole new reply). With the
        reply whose text is kept as refused should this try be refused too, so that a third try keeps the merge. The
        log line says which (`merge`)."""
        draft = self.soft_refused(address, failure)
        fields = draft and checks.named_fields(failure["reason"])
        if not fields or not isinstance(reply, models.Reply):
            return checked, reply
        joined = dataclasses.replace(reply, text=json.dumps(checks.keep_fields(draft, json.loads(reply.text), fields),
                                                            ensure_ascii=False))
        try:
            merged = checks.summary(joined, SCHEMA, checking, {**settings.numbers, **settings.words})
        except Exception as error:  # the merge refused where the whole reply passed: the whole reply
            line["merge"] = f"whole reply: the merge refused: {str(error)[:200]}"
            return checked, reply
        if not set(merged.soft) <= set(checked.soft):
            line["merge"] = f"whole reply: the merge adds {sorted(set(merged.soft) - set(checked.soft))}"[:300]
            return checked, reply
        line["merge"] = f"kept all but {sorted(fields)}"
        return merged, joined

    def rank_refused(self, address, now):
        """After a refused try that is due again: when its Incident is a candidate, the order is ranked again, so that it
        does not wait behind what is none ("candidates first"). Any other refused one waits behind those already in
        the order."""
        facts = self.facts(address)
        if facts and due.candidate(facts, self.kinds, now, self.settings.numbers, address in self.tables.covered()):
            self.ranked = None

    def draft(self, address, summary, words, problem, candidates):
        """A reply with only soft problems, kept to be stored should the last try fail: with the basis and the same
        event's candidates of its own try, which a later try's are not."""
        return {"summary": summary, "words": words, "problem": problem, "basis": self.tables.asked_basis(address),
                "candidates": checks.listed(candidates)}

    def keep(self, address, checked, checking, candidates, line, now, stale=False, earlier=None):
        """A checked Summary stored with its row for the Processor, in one short transaction, and its log line.
        `stale`: the draft of an earlier try, when it is one: stored on its own basis, written inside the write that
        stores it (written before, it would carry the id of the Incident held now, and the look there would pass)."""
        data = repairs.settle(checked.summary, checking.stored, earlier=earlier)  # earlier: a kept draft's Easy action
        # Shown as the site reads it; same_as is the summary row's.
        document = {key: value for key, value in data.items() if key != "same_as"}
        document["at"] = datetime.fromtimestamp(now, timezone.utc).strftime(SITE_TIME)
        # Who decided `library`: on the stored Summary, which no document shows (`made_of`), and in the log. The
        # list's value is the stored one: a reply still against the list after its one retry is stored with it, its
        # sentences as the model wrote them (none is made up here).
        document["library_by"] = checking.library_by
        if checking.listed:
            line["library_listed"] = checking.listed
            if document.get("library") is not (checking.listed != "not"):
                line["library_replied"] = document.get("library")  # overridden: the reply's value, the list's stored
                document["library"] = checking.listed != "not"
            if soft.against_list(document, checking.listed):  # its value the list's now: the opening alone
                line["library_opening_unfit"] = True
        else:
            line["library_products"] = list(checking.ids)
        line |= {"library_by": checking.library_by, "library": document.get("library")}  # None: nobody knows (v3)
        why = checks.same_why(data, candidates, self.led_by)  # one not listed, or not today's rule's, is not acted on
        same = data["same_as"] if why == "accepted" else None
        n = self.tables.keep(address, document, now, data["incident"], (data["products"] or [None])[0], same,
                             checked.words, bool(stale), stale.get("basis") if stale else checked.basis)
        self.serve(address)  # its attacked CVEs and products may have changed the order and the label
        # Every reply that named an id or had candidates listed keeps its decision; the Processor's follows in its own
        # trail.
        decided = {"same_as": {"named": data["same_as"], "candidates": len(candidates), "why": why}}             if data["same_as"] or candidates else {}
        self.trail.write(line | ({"outcome": "dropped"} if n is None else {"outcome": "stored", "n": n}) | decided)
        return True


    def recheck(self, now):
        """The stored Summaries' attacks by the recheck: a flag whose own text does not report attacks is cleared, unless
        the attack listing names the Incident. One log line each. True."""
        for address, document in self.tables.documents().items():
            facts = document.get("exploited") and self.facts(address)
            if facts and attacks.recheck(document, bool(facts.attacked), self.settings.number("attack_denial_words"),
                                         self.settings.number("attack_hedge_words")):
                self.tables.rewrite(address, document)
                self.serve(address)
                self.trail.write({"at": stamp(now), "incident": address, "outcome": "rechecked", "exploited": False})
        return True

    def made_of(self, address, facts=None):
        """The Incident's one document made now (`pipeline.document`) before the product table names it: the
        Processor's material and what was judged here. `facts`: as read a moment ago; None, read now. None when the
        Processor holds no Incident there or it cannot be read."""
        facts = facts or self.facts(address)
        if facts is None:
            return None
        failure = self.tables.failure(address)
        # Given up, or tried once more (`due.retry`; only so does a row past its last try lose `final`): told as given
        # up until that try lands, so a shown Incident does not leave the Board meanwhile.
        final = bool(failure and (failure["final"] or failure["tries"] >= self.settings.number("max_tries")))
        # Without `library_by`: the Summarizer's own note on its stored Summary, no part of the Incident's document
        # (the Publisher uploads a document's Summary whole but the fields `publisher/rows.py` names to drop).
        stored = self.tables.stored(address)[0]
        return document.document(facts, {"summary": stored and {key: value for key, value in stored.items()
                                                                if key != "library_by"},
                                         "quick_title": self.tables.quick(address), "final": final,
                                         "lines_pending": bool(stored) and lines.pending(self, facts, stored)},
                                 self.settings.numbers)

    def document_of(self, address, facts=None):
        """The Incident's document as served (`shown`), or None as `made_of`."""
        made = self.made_of(address, facts)
        return made and self.shown(made)

    def shown(self, made):
        names = self.names_now()
        view = naming.view(made, names, self.rules)
        order = [p["id"] for p in naming.one_id(made, names.aliases).get("products") or []]
        products = sorted((p for p in naming.products_of(view, "en", self.rules) if not p["id"].startswith("os:")),
                          key=lambda p: order.index(p["id"]) if p["id"] in order else len(order))
        summary = view.get("summary") or {}
        view = {key: value for key, value in view.items()
                if key not in ("known", "known_tier", "known_kind", document.PRODUCT_OS)}
        # Which Product is a system, of the named view: the naming may change a record Product's id and name.
        view |= document.product_os(view["products"])
        view[naming.SHOWN] = naming.shown_products(view, self.vendors)  # of the named view: what the Publisher reads
        return view | self.known.of([(p["id"], p["name"]) for p in products], summary.get("widely_used")) | {
            "wp_plugin": document.wp_plugin(view["brief"]["text"], summary, view["products"])}

    def names_now(self):
        """The product table, read from the store's documents as made when not read yet."""
        if self.inputs is None:
            self.inputs = {address: naming.slim(made) for address, made in self.tables.made().items()}
            self.board = self.tables.on_board()
            self.names = naming.table(self.inputs.values(), self.rules, self.board)
            self.tables.keep_aliases(self.names.aliases)
        return self.names

    def rename(self):
        """After documents as made changed, or the Processor's Board did (its reading of a Summary's answer changes no
        document and wakes nothing here): the table read again, and when it changed, every document whose named
        Products it changes is served again (a second reading with nothing changed writes nothing)."""
        if self.inputs is None:
            return
        board = self.tables.on_board()
        if not self.renamed and board == self.board:
            return
        self.renamed = False
        old = self.names_now()
        self.board = board
        new = naming.table(self.inputs.values(), self.rules, board)
        if new == old:
            return
        self.names = new
        self.tables.keep_aliases(new.aliases)
        for address, slim in self.inputs.items():
            if naming.view(slim, old, self.rules) != naming.view(slim, new, self.rules):
                for made in self.tables.made(address).values():
                    self.tables.serve(address, self.shown(made))

    def forget_gone(self):
        """`Tables.forget_gone`, and the table read without the Incidents gone."""
        gone = self.tables.forget_gone()
        if gone and self.inputs is not None:
            for address in gone:
                self.inputs.pop(address, None)
            self.renamed = True

    def serve(self, address, facts=None):
        """Writes the Incident's document when it changed (`document_of`). It is due no more before the document is
        made: a write of a part of it after that leaves it due again."""
        self.tables.undue(address)
        made = self.made_of(address, facts)
        if made is not None and self.tables.make(address, made) and self.inputs is not None:
            self.inputs[address] = naming.slim(made)
            self.renamed = True
        self.tables.serve(address, made and self.shown(made))

    def serve_all(self, now):
        """Every Incident's document as made first, then each served by the table read of them all, so none is served
        by a table that lacks the rest; the sign of life said between. True."""
        for address in self.tables.incidents():
            self.tables.undue(address)
            made = self.made_of(address)
            if made is None:
                self.tables.serve(address, None)
            else:
                self.tables.make(address, made)
            self.alive()
        self.inputs, self.renamed = None, False
        self.names_now()
        for address, made in self.tables.made().items():
            self.tables.serve(address, self.shown(made))
            self.alive()
        return True

    def serve_due(self):
        """The documents that are due (`Tables.due_documents`), then those the table read again changes (`rename`)."""
        for address in self.tables.due_documents():
            self.serve(address)
        self.rename()

    def name(self, now):
        """Names the pages a Summary would read of each Incident that is new or holds a record not there at its last
        naming: the first `pages_per_summary` of the pick (`sheet_pages` when it passes the sheets' gate), less those
        on an unreadable host or a host with a documented limit. Each is named once for an Incident and the Processor
        asks for it; again only for an Incident held back for a page whose answer the Processor keeps no more. One log
        line per page named."""
        for address in self.tables.unnamed():
            self.name_pages(address, now)
        for incident, page in self.tables.name_again():
            self.trail.write({"at": stamp(now), "named": page, "incident": incident, "again": True})

    def name_pages(self, address, now):
        """Names the pages of one Incident. Its facts (None when the Processor dropped it a moment ago) and the pages
        named now."""
        numbers = self.settings.numbers
        facts = self.facts(address)
        if facts is None:
            return None, []
        count = numbers["sheet_pages" if sheets.gated(facts, numbers) else "pages_per_summary"]
        # A code page already kept under its own address stays named as it is (the page table's, not the Facts': those
        # show the raw file's text under the code page's address).
        picked = [sonicwall.api(page) or (self.tables.kept_page(page) and page) or github.raw(page) or page
                  for page in picking.pages(facts)[:count] if not self.never_read(page)]
        named = self.tables.name(address, picked, facts.kept)
        for page in named:
            self.trail.write({"at": stamp(now), "named": page, "incident": address})
        return facts, named

    def never_read(self, page):
        """Whether the page is never named to be read: on an unreadable host, or on one no address of which is asked
        as a page (a documented limit; addresses with no page of their own)."""
        return self.unused(page) or self.settings.unasked(host_of(page)) is not None

    def unused(self, page):
        """Whether what is kept of the page is not read (for a sheet): on an unreadable host or one with a documented
        limit. A page on a host whose addresses have no page of their own is an entry's own text, kept by the
        Processor (a forum's post): read as any kept page."""
        return picking.on(page, self.unreadable) or self.settings.unasked(host_of(page)) == "limited"

    def failed(self, request, error, asked):
        """The platform gave no reply: no try is counted. A budget error pauses all model work; any other error is
        asked again after the wait, and one alert comes at the set number in a row."""
        now, settings = self.clock(), self.settings
        self.trail.write({"at": stamp(now), "request": request.kind, "incident": request.incident,
                          "model": request.model, "seconds": round(now - asked, 3),
                          "outcome": "budget" if error.budget else "error", "reason": self.cut(error)})
        if error.budget:
            self.errors = 0
            paused = self.tables.probe_at() is not None  # another request in flight found it out first
            self.tables.pause(now + settings.number("probe_seconds"))
            if not paused:
                self.trail.alert(now, f"summarizer: paused, the platform's budget is out ({str(error)[:ALERT_CHARS]}); one"
                                      f" small request every {settings.number('probe_seconds')} s tries it")
        else:
            self.errors, self.retry_at = self.errors + 1, now + settings.number("error_wait_seconds")
            if self.errors == settings.number("error_alert_after"):
                self.tables.errors_told(now)
                self.trail.alert(now, f"summarizer: {self.errors} errors of the platform in a row; the last:"
                                      f" {str(error)[:ALERT_CHARS]}")
        return False

    def answered(self):
        """A reply of the platform came: its errors in a row end, and when their alert was sent, one alert more says it
        answers again. That the alert was sent is kept in the store: a restart between still tells it once."""
        self.errors = 0
        if self.tables.errors_over():
            self.trail.alert(self.clock(), "summarizer: the platform answers again")

    def probe(self, now):
        """The probe of a pause: its success ends the pause; any error keeps it, to be tried again in a period."""
        settings = self.settings
        request = models.Request("probe", "", settings.model, settings.effort, settings.number("max_tokens"),
                                 settings.number("request_timeout_seconds"), *PROBE)
        asked = self.clock()
        try:
            reply = self.ask(request)
        except models.Failed as error:
            now = self.clock()
            self.tables.pause(now + settings.number("probe_seconds"))
            self.trail.write({"at": stamp(now), "request": "probe", "model": request.model,
                              "seconds": round(now - asked, 3), "outcome": "budget" if error.budget else "error",
                              "reason": self.cut(error)})
            return False
        now = self.clock()
        self.tables.resume()
        self.ranked = None  # a candidate of when the pause began may be none now: the order is ranked again
        self.trail.write({"at": stamp(now), "request": "probe", "model": request.model, **sheets.usage(reply),
                          "seconds": round(now - asked, 3), "outcome": "resumed"})
        self.trail.alert(now, "summarizer: resumed, the platform's budget is back")
        return True


def open(settings_path, clock, model=None):
    """`model`: the tests' stand-in; none, the platform through the SDK with the key of the environment, and with no
    key no model at all: the Summarizer says so once, asks nothing and stays alive."""
    settings = Settings(settings_path)
    unreadable = listed(settings.unreadable_hosts, "unreadable_hosts")
    vendors, news_hosts, cnas = lists(settings)
    try:
        known = Known.read(settings.well_known, led_by(vendors))
    except (OSError, ValueError) as error:  # ValueError: not JSON, or JSON of another form
        raise SettingsError(f"well_known: {error}") from None
    try:
        listed_libraries = libraries(settings.libraries, led_by(vendors))
    except (OSError, ValueError) as error:
        raise SettingsError(f"libraries: {error}") from None
    try:  # the Processor's table, its names only: a distribution's product off the list does not hold the list back
        table = json.loads(settings.distributions.read_text("utf-8")) if settings.distributions else {}
        if not isinstance(table, dict):
            raise ValueError("not an object of distributions")
        distributions = tuple(table)
    except (OSError, ValueError) as error:  # ValueError: not JSON, or JSON of another form
        raise SettingsError(f"distributions: {error}") from None
    key = os.environ.get(KEY, "").strip()
    store = Store(settings.store, settings.number("store_wait_seconds"))
    try:  # one thread more than the Summaries in flight: a titles request or the probe beside them
        return Summarizer(settings, store, Trail(settings.log_dir / SUMMARIZER, settings.number("log_days")), clock,
                          model or (models.Model(api_key=key, at_once=settings.number("summaries_at_once") + 1)
                                    if key else None), unreadable, known, vendors, news_hosts, cnas,
                          listed_libraries, distributions)
    except BaseException:  # its tables could not be made (a busy store): the file is let go, to be opened again
        store.close()
        raise


def led_by(vendors):
    return sorted({f"{' '.join(name.lower().split())} " for name in vendors.values()})
