"""The Processor's loop: every stored answer, in stored order, each worked whole before the next.

It has no cycle, uses no model and makes no request. Its position is kept in the same file as its tables and moves in
the transaction that writes the last of an answer's changes, so a restart neither repeats an answer nor skips one."""

import hashlib
import re
import json
import sqlite3
import time
import traceback
from collections import Counter, namedtuple
from contextlib import nullcontext
from datetime import datetime, timedelta

from pipeline import mentions, watch
from pipeline.brief import RECORD
from pipeline.conversion import content_type
from pipeline.handkept import for_mentions
from pipeline.pacing import host_of
from pipeline.processor import distros, readers, states
from pipeline.processor.linking import AWAITS, BEFORE, OLD, REPEAT, UNDATED, UPDATED, Linking
from pipeline.processor.linking import digest as hashed
from pipeline.processor.tables import JUDGED, NAMED, SUMMARY, Tables
from pipeline.records import cve_of
from pipeline.settings import DAY, FEED_KINDS, Settings, SettingsError
from pipeline.store import PAST, PROCESSOR, Store, stamp
from pipeline.trail import SAID_CHARS, Trail

FEEDS = FEED_KINDS  # the kinds whose answers are a feed's entries
NUMBERED = re.compile(r"USN-(\d+)-(\d+)")
# The reader of a kind's body (`Processor.opened_source`, `opened_gated`); a feed-kind Source may name its own.
READERS = {"cve-list": readers.delta, "record": readers.record, "attack-listing": readers.kev, "nvd": readers.nvd,
           "stories": readers.stories, "repositories": readers.repositories, "change-list": readers.changes,
           "signal": readers.signal, "notice-log": readers.notices} | dict.fromkeys(FEEDS, readers.feed)


def seconds(text):
    """A time as the store writes it."""
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def score_day(text):
    """The day of an EPSS file's score date as its first line writes it ("2026-12-02T12:00:21Z"): its first ten
    characters. The date as written is what is kept (`epss_snapshot`); days are what is compared."""
    return datetime.strptime(text[:10], "%Y-%m-%d").date()


def error_text(error):
    """An error's text as a log line keeps it (`trail.SAID_CHARS`): what cannot be read (`readers.Unreadable`) in its
    own words, any other error with its type."""
    return (str(error) if isinstance(error, readers.Unreadable) else f"{type(error).__name__}: {error}")[:SAID_CHARS]


class Processor:
    def __init__(self, settings, store, trail, clock, words=(), news_hosts=(), cnas=None):
        """`news_hosts`, `cnas`: the hand-kept lists the Mentions are made with, as the Summarizer reads them."""
        self.settings, self.store, self.trail, self.clock = settings, store, trail, clock
        self.tables = Tables(store, settings.number("keep_days") * DAY,
                             distros.load(settings.distributions) if settings.distributions else {},
                             settings.number("notice_hours"), settings.number("page_days") * DAY,
                             mentions.Told({name: source["kind"] for name, source in settings.sources.items()},
                                           cnas or mentions.NO_CNAS, news_hosts, settings.numbers),
                             carried={name for name, one in settings.sources.items()
                                      if one["reader"] in readers.MARKED})  # the Nuclei index's, GitHub's
        self.day = None  # the day the distribution rows were last made for every Incident (`distro_incidents`)
        self.linking = Linking(self.tables, settings, words)
        self.said = self.began = None  # when it last said it was alive; when it first did, since this start
        # A store whose records were kept before the whole record was: each held CVE's record is asked for again, with
        # no naming, at every start until it has arrived, and its answer is opened also when its bytes are those
        # worked last. A Summary reads the whole record.
        unwhole = self.tables.unwhole()
        if unwhole:
            now = clock()
            with self.tables.writing():
                for cve in unwhole:
                    self.tables.reopen(readers.record_address(cve))
                    self.linking.fetch_record(cve, None, None, now)
            self.linking.asked = set()
            self.trail.write({"at": stamp(now), "records_asked": len(unwhole), "why": "kept without the whole record"})

    def close(self):
        self.store.close()

    def unasked(self, now):
        """At a start: what the store holds, from before a host's entry said no address of it is asked as a page, of
        askings and of namings that wait at such a host, ends (`Linking.unask_hosts`); a line in the log when there
        was any."""
        with self.tables.writing():
            ended, answered = self.linking.unask_hosts()
        if ended or answered:
            self.trail.write({"at": stamp(now), "unasked": ended, "named_unanswered": answered})

    def alive(self):
        """Says it is alive when that is due. Never inside a transaction: the Fetcher must see it at once."""
        now = self.clock()
        if self.said is None or now - self.said >= self.settings.number("alive_every_seconds"):
            self.store.alive(PROCESSOR, now)
            self.began = now if self.began is None else self.began
            self.said = now
            watch.others(PROCESSOR, self.store, self.settings, self.trail, now, self.began)  # the three others
        return now

    def work(self):
        """Works the next stored answer. False when there is none."""
        now = self.alive()
        self.linking.now = now
        if self.day is None:  # the first after a start, before anything else: the settings may say more than before
            self.unasked(now)
        # The day the distribution rows are made for, taken here: the time is never asked inside a write.
        day = self.tables.today = time.strftime("%Y-%m-%d", time.gmtime(now))
        self.summaries(now)
        if day != self.day:  # a release whose end came drops its rows; the first after a start reads the table anew
            for incident in self.tables.distro_incidents():  # an Incident a write, the sign of life between
                with self.tables.writing():
                    self.tables.redistro(incident)
                self.alive()
            self.day = day
        self.given_up(now)
        self.judgments(now)
        self.named(now)
        answer = self.tables.next_answer()
        if answer is None:
            return False
        self.linking.asked, self.linking.linked, self.linking.undated = set(), 0, 0
        try:
            counts = self.answer(answer)
        except sqlite3.OperationalError:
            raise  # the store itself (locked past its wait, the disk): after a restart the same answer is worked again
        except Exception as error:  # also what the store refuses of a value (a constraint, a type): the answer's fault
            counts = self.failed(answer, error, now)
        if self.linking.asked:
            counts["records_asked"] = len(self.linking.asked)
        if self.linking.linked:
            counts["linked"] = self.linking.linked
        if self.linking.undated:  # a Source names where its pages state their day, and a page states none there
            counts["page_undated"] = self.linking.undated
        self.trail.write({"at": stamp(now), "id": answer["id"], "source": answer["source"],
                          "address": answer["address"]} | counts)
        return True

    def counted(self, answer):
        """The name a Source's answers in a row are counted under (those that cannot be read, and those that hold an
        entry with no date): the Source's, and for a later page of a read that is no window that page's own
        ("proxmox-ve: page 1"). Such a read is the same pages each time (a thread's last and the one before it): in
        one row, the page that always reads would end the row at every read, and the one that broke never reach its
        alert. A window's pages are slices of one answer, counted as one. None: no Source's answer."""
        source, page = answer["source"], answer["page"]
        if source is None or not page or self.settings.sources.get(source, {}).get("windowed"):
            return source
        return f"{source}: page {page}"

    def in_a_row(self, name, text):
        """One more answer in a row under `name` (`Tables.unread`): at the set number (unreadable_alert_after), one
        alert, `text(row)` its words, and none after it. A good one ends the row (`Tables.read`, where it is told).
        Returns the row."""
        row = self.tables.unread(name)
        if row == self.settings.number("unreadable_alert_after"):
            self.trail.alert(self.clock(), text(row))
        return row

    def failed(self, answer, error, now):
        """The Processor's own code failed on this answer. Its open transaction was undone; what it committed in its
        own short transactions (entries of a log) stays and is worked once. Said with why and passed over, so that one
        answer nobody foresaw never stops every answer after it; counted as an answer that cannot be read (the alert
        at the set number in a row), and for a record as one of its tries."""
        why = f"{type(error).__name__}: {error}"[:SAID_CHARS]  # with its type, whatever it is
        self.trail.event(now, "failed", answer=answer["id"], error=traceback.format_exc())
        counts, kind = {"failed": why}, self.kind(answer)
        steps = STEPS.get(kind, PASSED)
        name = self.counted(answer) or (steps.row(self, answer["address"]) if steps.row else "page")
        with self.tables.writing():
            if kind == "record":
                said = self.linking.answered(cve_of(answer["address"]), answer["status"],
                                             seconds(answer["asked_at"]), False, True)
                if said:
                    counts["record"] = said
            row = self.tables.unread(name)
            self.read_whole(answer, False)
            if kind == "page" and self.linking.heard(answer["address"], seconds(answer["answered_at"])):
                counts["named_answer"] = 1  # what failed is its answer too: it is asked no more
            self.tables.move(answer["id"])
        if row == self.settings.number("unreadable_alert_after"):
            self.trail.alert(now, f"{name}: {row} answers in a row that the Processor failed on or cannot read; the"
                                  f" last: {why} (answer {answer['id']}, {answer['address']})")
        self.linking.asked, self.linking.linked, self.linking.undated = set(), 0, 0  # what it asked for and joined was undone with it
        self.linking.parted, self.linking.joining = [], []
        return counts

    def given_up(self, now):
        """A Summary given up for good puts its Incident on the Board with its source's own text, as when the Summarizer
        is stopped; an answer read later still rules (`summaries`)."""
        incidents = self.tables.given_up()
        if not incidents:
            return
        with self.tables.writing():
            for incident in incidents:
                self.tables.say(incident, True)
        self.trail.write({"at": stamp(now), "given_up": len(incidents)})

    def summaries(self, now):
        """Reads what the Summarizer wrote since the last look, as arriving data: whether an Incident is one, its one
        product, and the Incident it tells the same event as. A "yes" puts it on the Board; a "no" takes off only what
        no machine shows. The product is the Product of its CVEs whose records name none, and may gather them. The
        same event puts a CVE-less Incident into the one it names: two CVE-less ones, or into a CVE's Incident. The
        Processor never writes that table."""
        rows = self.tables.summaries()
        if not rows:
            return
        counts = Counter()
        with self.tables.writing():
            for _, address, incident, named, same in rows:
                held = self.tables.incident_at(address)
                if held is None:  # dropped since, or gone into another Incident
                    counts["unknown"] += 1
                else:
                    self.tables.say(held, incident)
                    if named:
                        self.linking.summarized(held, named)
                    counts["yes" if incident else "no"] += 1
                    # What its own Summary calls none names no event (only a fault of the Summarizer writes it).
                    if same and incident:
                        self.same_event(held, address, same, now, counts)
            gathered = self.linking.gather(now)
            if gathered:
                counts["gathered"] = gathered
            self.tables.move(rows[-1][0], SUMMARY)
        self.trail.write({"at": stamp(now), "summary": rows[-1][0]} | counts)

    def same_event(self, held, address, same, now, counts):
        """Its Summary names another Incident as the same event: the Processor's decision kept in the trail, every one,
        and an accepted one told with both titles and the address kept."""
        why, went, into = self.linking.same(held, same, now)
        self.trail.write({"at": stamp(now), "same_event": {"incident": address, "same_as": same, "why": why}
                          | ({"into": into} if into else {})})
        if why == "accepted":
            counts["same_event"] += 1
            self.trail.alert(now, f'same event: "{self.tables.title(went)}" went into "{self.tables.title(into)}" ({into})')

    def judgments(self, now):
        """Reads what the Summarizer judged notice items to be since the last look, as requests: an item it judged a
        discussion is placed again as a discussion (`Linking.kind`), with what it is the own item of. The Processor
        never writes that table."""
        rows = self.tables.judgments()
        if not rows:
            return
        counts = Counter()
        with self.tables.writing():
            for _, source, item, kind in rows:
                if kind == "discussion":
                    self.linking.demoted(source, item, now)
                counts[kind] += 1
            gathered = self.linking.gather(now)
            if gathered:
                counts["gathered"] = gathered
            self.tables.move(rows[-1][0], JUDGED)
        self.trail.write({"at": stamp(now), "judged": rows[-1][0]} | counts)

    def named(self, now):
        """Reads the pages the Summarizer named since the last look, as arriving data: each is asked for once. What
        had its answer keep_days ago goes, with a page kept only because it was named. The Processor never writes
        that table."""
        rows, gone = self.tables.named(), self.tables.named_before(now - self.settings.number("keep_days") * DAY)
        due = self.linking.due()
        if not rows and not gone and not due:
            return
        counts = Counter(what for _, what in due)
        with self.tables.writing():
            for address, what in due:
                self.linking.overdue(address, what)
            for address in gone:
                self.tables.unname(address)
                if not self.tables.wanting(address):
                    self.tables.forget(address)
            for _, address in rows:
                counts[self.linking.name(address)] += 1
            if rows:
                self.tables.move(rows[-1][0], NAMED)
        self.trail.write({"at": stamp(now)} | ({"named": rows[-1][0]} if rows else {}) | counts
                         | ({"named_gone": len(gone)} if gone else {}))

    def cut(self):
        """Midnight of the day the Processor started on, by day_utc_offset_hours: a start takes nothing from before.
        Earlier while the program for past days is at work (`pipeline/past.py`, off as shipped): the start of the UTC
        day it asks next. Its rows of the store's progress say how far back it has asked, and it writes them before
        its first request, so the cut is back at a day before that day's answers come, whichever program was started
        first; a day at a time, as that program goes."""
        offset = self.settings.number("day_utc_offset_hours") * 3600
        own = (self.tables.began() + offset) // DAY * DAY - offset
        asked = [end for name, (_, end) in self.tables.store.progress().items() if name.startswith(PAST) and end]
        return min([own] + [(end - 1) // DAY * DAY for end in asked]), own

    def look_back(self, own, received, counts):
        """The cut has moved back since what is kept of the CVEs from before it was last looked through: those kept
        rows start their Incidents now (`Linking.opened`), once, and the log says how many and where the cut is."""
        cut, was = self.linking.start, self.tables.opened()
        if cut < (own if was is None else was):
            with self.tables.writing():
                counts["opened"] = self.linking.opened(own if was is None else was, received)
                self.tables.open(cut)
            counts["cut"] = stamp(cut)

    def copied(self, answer, kept=None):
        """The Markdown copy the Fetcher kept of an answer's page; with none, the answer cannot be read as a page.
        `kept`: the row of the last good answer, for a "not changed" answer that is opened again: the copy is that
        one's (a "not changed" answer has no body and no copy of its own)."""
        if kept is not None:
            answer = self.tables.copy_of(kept)
        if answer["markdown"] is None:
            raise readers.Unreadable("no Markdown copy of the page" + (f": {answer['unconverted']}" if answer["unconverted"] else ""))
        return self.tables.markdown(answer["markdown"])

    def entries_of(self, source, address, answer, kind, counts):
        """Of an address's good answers up to this one, the bodies whose entries are not kept yet, each with its
        entries ({an entry's id: what it says}, `states.entries`) or None: they cannot be read. Read outside any
        transaction; the same body again is not read again. Entries that cannot be read are said in the log, but of
        an answer the log says already cannot be read."""
        own, made = self.settings.sources[source], []
        for id, body, sha256 in self.tables.entries_unkept(source, address, answer["id"]):
            try:
                text = self.copied(self.tables.copy_of(id)) if own.get("reader") in readers.COPIED else None
                made.append((sha256, states.entries(kind, own, self.tables.body(body), text)))
            except sqlite3.Error:
                raise  # the store's fault, not the body's
            except Exception as error:
                made.append((sha256, None))
                if id != answer["id"] or "unreadable" not in counts:
                    counts["entries_unread"] = error_text(error)
        return made

    def as_received(self, address, body):
        """A page as it came, for a host whose entry says where its pages state the time they were published
        (`page_published`); None for every other host, whose body is not loaded. The one thing the Processor reads
        from a page as received and not from its Markdown copy: the copy is the page's text, and such a time is
        written in the markup."""
        if self.settings.page_published(host_of(address)) is None:
            return None
        raw = self.tables.body(body)
        # shortcut: read as UTF-8 whatever charset the answer states, a byte that is none costing its character;
        # upgrade when a host states its time in text that is not ASCII.
        return None if raw is None else bytes(raw).decode("utf-8", "replace")

    def unstated(self, address, none):
        """A page of a host whose entry says where its pages state the time they were published (`page_published`) was
        opened, and states none there (`none`) or states one. When the host's markup changes the pattern finds
        nothing, and its notices keep their feed's date with no other sign: one alert at the set number of such pages
        in a row, none after it, and a page that states its time ends the row."""
        host = host_of(address)
        name = f"{host}: page_published"
        if not none:
            self.tables.read(name)
        else:
            self.in_a_row(name, lambda row: f"{host}: {row} pages in a row state no time where its entry's"
                                            f" page_published looks; its notices keep their feed's date; the last:"
                                            f" {address}")

    def plain_text(self, answer):
        """What a page's answer is when it is plain text (`text/plain`, `text/markdown`: a raw .txt or .md advisory):
        its text as it came, in the charset the answer states, within the least and the most an HTML page has. With
        no charset stated it is read as UTF-8, and a byte that is none costs its character, not the page (many a
        .txt states none and holds one accented name). None for any other answer, and for one that is no text (a
        zero byte in its first 1024, or a PDF). Read here and not in the Fetcher's conversion, which would keep a second copy of every
        `text/plain` answer of a Source (the CVE list's records come so)."""
        try:
            kind, charset = content_type(json.loads(answer["headers"] or "[]"))
            body = self.tables.body(answer["body"])
            if kind not in ("text/plain", "text/markdown") or len(body) > self.settings.number("markdown_max_bytes"):
                return None
            if bytes(1) in body[:1024] or body.lstrip()[:5] == b"%PDF-":  # no text, whatever its answer calls it
                return None
            text = body.decode(charset) if charset else body.decode("utf-8", "replace")
            text.encode("utf-8")  # a charset may decode to half a character pair, which no store can write
        except (ValueError, LookupError, TypeError):  # not in its charset, a charset nobody knows, no body
            return None
        return text if len(text.strip()) >= self.settings.number("markdown_min_characters") else None

    def json_text(self, address, answer):
        """What a named address's answer is when it is JSON (an object or a list): its text as it came, to be kept as
        the page's text (a vendor's API answers where its page has none). None for any other answer."""
        if not self.tables.waiting(address):
            return None
        try:
            text = self.tables.body(answer["body"]).decode("utf-8")
            return text if isinstance(json.loads(text), (dict, list)) else None
        except (ValueError, AttributeError):  # not UTF-8, not JSON
            return None

    def by_rule(self, text, counts):
        """A page's text that came as it is (plain text, a named address's JSON): for a CSAF 2.0 document, whatever its
        answer calls itself (CISA's files come as `text/plain`), the text made by rule from it (`readers.csaf_text`);
        where the rule fails on it, its text as it came, said in the log's `counts`. Any other text as it came."""
        if text is None or text.lstrip()[:1] != "{":
            return text
        try:
            return readers.csaf_text(readers.csaf(text))
        except readers.Unreadable:  # any other JSON is kept whole: SonicWall's API is read so, by the Summarizer
            return text
        except Exception as error:  # a file nobody foresaw: kept whole, as before the rule, never passed over
            counts["csaf_failed"] = error_text(error)  # never a `readers.Unreadable`: that is taken above
            return text

    def kind(self, answer):
        """What an answer is to the Processor: its Source's kind, or for an Asked address what the address is."""
        if answer["source"] is not None:
            return self.settings.sources.get(answer["source"], {}).get("kind")
        if cve_of(answer["address"]):
            return "record"
        if self.tables.lookup_at(answer["address"]):
            return "lookup"
        if self.tables.wanting(answer["address"]) or self.tables.waiting(answer["address"]):
            return "page"
        return None  # a page nobody wants any more is passed

    def told(self, source, rows, one=False):
        """What a distribution says of the CVEs that are held: {a CVE: its rows}. What differs from what is kept is
        written, a CVE in a short transaction of its own with the sign of life after it, so that a large answer never
        holds the store; what the distribution no longer says, or says of a CVE nobody holds any more, goes. Nothing
        is started; a held CVE whose lines changed makes its Incident's distribution rows again, which mark it
        `distro` when they change (`keep_fact`, `redistro`). Returns the log's counts. `one`: the caller holds one
        transaction for the whole file, so none a CVE and no sign of life inside it."""
        kept, counts = self.tables.facts_of(source), Counter(items=len(rows))
        each, live = (nullcontext, lambda: None) if one else (self.tables.writing, self.alive)
        for cve, said in rows.items():
            new = hashed(said)
            if kept.get(cve) == new:
                counts[REPEAT] += 1
                continue
            with each():
                self.tables.keep_fact(cve, source, new, json.dumps(said, ensure_ascii=False))
            counts[UPDATED] += 1
            live()
        for cve in kept.keys() - rows.keys() - getattr(rows, "passed", frozenset()):  # a row passed takes nothing away
            with each():
                self.tables.drop_fact(cve, source)
            counts["gone"] += 1
            live()
        return counts

    def advised(self, source, advisories, received):
        """GitHub's reviewed advisories, one window of them: what each says of the CVE it names is kept as a fact of that
        CVE, held or not, so that an Incident that takes the CVE later has it, as the catalog's and NVD's rows are
        kept. A CVE's fact holds what each advisory naming it says, by its GHSA id. An advisory that is withdrawn, or
        that names another CVE or none now, is taken out of the fact of each CVE it named; a fact with none left goes.
        Nothing is started; a change on a held CVE marks its Incident `fact` (`keep_fact`). Each CVE named is seen
        now, and a fact of a CVE nobody holds that the list has not named for keep_days goes. A window holds what
        changed in it: what an answer does not name is not taken away. Returns the log's counts."""
        counts = Counter(items=len(advisories))
        with self.tables.writing():  # a window's answer is a page of 100 advisories at most
            for one in advisories:
                named = None if one["withdrawn"] else one["cve"]
                for cve in sorted(self.tables.naming(source, one["ghsa_id"]) | {named} - {None}):
                    kept = self.tables.fact(cve, source)
                    said = [other for other in (kept.facts if kept else [])
                            if other["ghsa_id"] != one["ghsa_id"]]
                    if cve == named:
                        said = sorted(said + [one["said"]], key=lambda other: other["ghsa_id"])
                    if not said:
                        self.tables.drop_fact(cve, source)
                        counts["gone"] += 1
                        continue
                    new = hashed(said)
                    counts[REPEAT if kept and kept.hash == new else UPDATED] += 1
                    self.tables.keep_fact(cve, source, new, json.dumps(said, ensure_ascii=False), received)
            aged = self.tables.forget_facts(source, received - self.settings.number("keep_days") * DAY)
        if aged:
            counts["aged_facts"] = aged
        return counts

    # A distribution's lookups.

    def gate(self):
        """The Sources whose data lets a held CVE be looked up (Debian's, Alpine's)."""
        return [name for name, source in self.settings.sources.items() if source.get("gate")]

    def lookup_name(self, address):
        """A lookup's name in the count of answers that cannot be read: apart from its signal's."""
        row = self.tables.lookup_at(address)
        return f"{row['source']} lookup" if row else "lookup"

    def end_lookup(self, row):
        """A lookup goes, and all it left: its ask, its answers, its rows."""
        self.tables.store.unask(row["address"])
        self.tables.unanswer(row["address"])
        self.tables.unwork(row["address"])
        self.tables.drop_lookup(row["cve"], row["source"])  # first: its read no longer counts for the rows
        self.tables.drop_fact(row["cve"], row["source"])

    def signalled(self, source, listed, received):
        """A distribution's signal: of each held CVE its gate knows, the lookup is asked when the signal's time for it
        (a change list's line, or a signal's last change) is newer than the one it was last asked for, and the
        address asked once a lookup is asked when the lookup starts. A lookup whose CVE is held no more, or no
        longer known to the gate, goes with its rows; one whose life is over is asked no more, its rows stay."""
        own, counts = self.settings.sources[source], Counter()
        gated = self.tables.gated(self.gate())
        for which in ("lookup", "lookup_once"):
            if which not in own:
                continue
            name = source if which == "lookup" else f"{source}/once"
            kept = self.tables.lookups(name)
            for cve in kept.keys() - gated:
                self.end_lookup(kept.pop(cve))
                counts["lookups_gone"] += 1
            for cve in sorted(gated):
                changed, path = listed.get(cve, (None, None)) if isinstance(listed, dict) else (listed, None)
                if changed is None:
                    continue  # the list does not name it
                row = kept.get(cve) or {"cve": cve, "source": name, "address": None, "first": received, "lined": 0,
                                        "listed": None, "asking": 0, "tries": 0}
                if received > self.lookup_end(row):
                    continue
                if row["listed"] is not None and (which == "lookup_once" or changed <= row["listed"]):
                    continue
                address = own[which].format(cve=cve, year=cve.split("-")[1], path=path or "")
                if row["address"] not in (None, address):  # the distribution moved its file
                    self.end_lookup(row)
                row |= {"address": address, "listed": changed, "asking": 1, "tries": 0}
                self.tables.store.ask(address, self.settings.number("lookup_retry_seconds"), self.lookup_end(row),
                                      conditional=True)
                self.tables.keep_lookup(row)
                counts["looked_up"] += 1
        return counts

    def noticed(self, source, listed, received):
        """A notice log (Ubuntu's): what its notices say of the held CVEs the gate knows is written as one distribution's
        facts (`told`): a row per release and source package of each notice naming the CVE, and of each regression
        notice (USN-N-k that names no CVE) a row on the same release and package as a kept USN-N-* that names it,
        marked as naming none. Kept as said: which one a line shows is decided where the rows are made
        (`distros.ubuntu`, `distros.later`). A notice is kept while it gives such a row, and otherwise
        notice_keep_days, for a CVE held later."""
        keep, counts = received - self.settings.number("notice_keep_days") * DAY, Counter()
        with self.tables.writing():
            kept = self.tables.notices(source)
            if kept and listed and min(one["published"] for one in listed) > kept[-1]["published"]:
                counts["gap"] = 1  # more notices came between two answers than one answer lists
            for one in listed:
                self.tables.keep_notice(source, one)
        kept, gated, rows, giving = self.tables.notices(source), self.tables.gated(self.gate()), {}, set()

        def said(one, package, names=True):
            return {"notice": one["id"], "published": one["published"]} | package | ({} if names else {"names_cve": False})
        for one in kept:
            for cve in set(one["cves"]) & gated:
                rows.setdefault(cve, []).extend(said(one, package) for package in one["packages"])
                giving.add(one["id"])
            number = NUMBERED.fullmatch(one["id"])
            if one["cves"] or not number or number[2] == "1":
                continue
            for first in kept:
                if first["cves"] and first["id"].startswith(f"USN-{number[1]}-"):
                    pairs = {(package["release"], package["package"]) for package in first["packages"]}
                    for cve in set(first["cves"]) & gated:
                        again = [said(one, package, False) for package in one["packages"]
                                 if (package["release"], package["package"]) in pairs]
                        if again:
                            rows.setdefault(cve, []).extend(again)
                            giving.add(one["id"])
        for cve, said_of in rows.items():  # each once, in the order they were published
            rows[cve] = sorted({json.dumps(row, sort_keys=True): row for row in said_of}.values(),
                               key=lambda row: (row["published"], row["notice"], row["release"], row["package"]))
        with self.tables.writing():
            self.tables.forget_notices(source, keep, giving)
        return counts + Counter(self.told(source, rows))

    def lookup_end(self, row):
        """When a lookup's life ends: lookup_days from its first ask, lookup_more_days more once it has a line. An ask is
        kept until then: an outage or a refusal is the Fetcher's to rest from, and an ask that ran out early would let
        it forget that rest."""
        days = self.settings.number("lookup_days") + (self.settings.number("lookup_more_days") if row["lined"] else 0)
        return row["first"] + days * DAY

    def looked(self, address, answer, rows, received, unreadable):
        """A lookup's answer. Its rows (when it was read) are kept as given; a good answer, a 304 or a 404 ends the ask,
        except that a change list's lookup is asked once more lookup_again_seconds after its first good answer.
        Anything else (no answer, a refusal, an outage) leaves it asked: the Fetcher rests from those. What cannot be
        read is not the Fetcher's to see: lookup_tries of it in a row end the ask, and the distribution's next change
        asks again."""
        row, status = self.tables.lookup_at(address), answer["status"]
        if row is None:
            return {}
        if unreadable and row["asking"]:
            row["tries"] += 1
            given_up = row["tries"] >= self.settings.number("lookup_tries")
            if given_up:
                self.tables.store.unask(address)
                row["asking"] = 0
            self.tables.keep_lookup(row)
            return {"lookup": "given_up" if given_up else "asking"}
        if answer["failure"] is not None or status not in (200, 304, 404):
            return {"lookup": "asking"}
        counts, row["tries"] = Counter(), 0
        if status != 404:  # read: a notice's line on its CVE may give way to the file's now (`distros.ubuntu`)
            row["read"] = received
        if rows is not None:
            new = hashed(rows)
            if (self.tables.fact(row["cve"], row["source"]) or (None,))[0] != new:
                self.tables.keep_fact(row["cve"], row["source"], new, json.dumps(rows, ensure_ascii=False))
                counts[UPDATED] += 1
            row["lined"] = int(row["lined"] or readers.lined(rows))
            if row["lined"] and row["source"].endswith("/once"):  # a line of the auxiliary answer is a line of its lookup
                base = self.tables.lookups(row["source"].removesuffix("/once")).get(row["cve"])
                if base and not base["lined"]:
                    base["lined"] = 1
                    self.tables.keep_lookup(base)
                    if base["asking"] == 1:  # an ask still out is kept to the new end
                        self.tables.store.ask(base["address"], self.settings.number("lookup_retry_seconds"),
                                              self.lookup_end(base), conditional=True)
        again = self.settings.sources.get(row["source"], {}).get("lookup_again_seconds")
        if again and row["asking"] == 1:  # a 404 too: Red Hat's API answered 404 for the newest CVEs its list named
            self.tables.store.ask(address, again, self.lookup_end(row), conditional=True)
            row["asking"], counts["lookup"] = 2, "again"
        else:
            self.tables.store.unask(address)
            row["asking"], counts["lookup"] = 0, "ended" if status != 404 else "ended_404"
        self.tables.keep_lookup(row)
        self.tables.redistro(self.tables.incident_of_cve(row["cve"]))  # after the read is kept: the rows read it
        return dict(counts)

    def read_whole(self, answer, good):
        """A windowed Source is read again from where it was last read whole, at an answer with the window its read
        asked. A page that was not read (it cannot be read, or it failed on its way) leaves what its window adds
        unread, and its read is not whole: if another page of that read moved the point, the point goes back to where
        it stood before the read, and no later page of it moves the point. A readable window that starts past the
        point leaves the span between read by no window: the Fetcher is asked to read again from the point (`again`),
        and at the reread_tries-th asking that did not read it, one alert and no more asking. A readable answer of a
        read begun before the last asking changes nothing: it was stored already, and counted it would use up the
        tries before one reading again had come. Returns what the log's line says, or None.

        One read is remembered as not whole: a Source's reads follow one another in the store, and the program for
        past days stores no window with its answers (a test: its windows move nothing). A limit: the Fetcher stopped
        in the middle of a read stores no sign of it, so a page of that read may have moved the point."""
        source, since, until, read = answer["source"], answer["since"], answer["until"], answer["read"]
        if since is None or not self.settings.sources.get(source, {}).get("windowed"):
            return None  # no window: an answer from before the window was kept, or another program's
        # Nothing read yet: the look-back begins at its window's start.
        row = self.tables.read_whole(source) or {"source": source, "read_until": since, "moved_by": None,
                                                  "moved_from": None, "holed": None, "asked": None, "tries": 0}
        last, said = row["read_until"], None
        if not good:
            if row["moved_by"] == read:
                row["read_until"] = row["moved_from"]
            row["holed"] = read
        elif row["holed"] != read and (row["asked"] is None or seconds(read) > row["asked"]):
            if since <= last < until:
                if row["tries"]:
                    said = {"outcome": "closed", "from": stamp(last), "tries": row["tries"]}
                row.update(read_until=until, moved_by=read, moved_from=last, tries=0)
            elif since > last and row["tries"] < self.settings.number("reread_tries"):
                self.tables.store.ask_again(source, last)
                row.update(asked=self.clock(), tries=row["tries"] + 1)
                said = {"outcome": "asked", "from": stamp(last), "to": stamp(since), "tries": row["tries"]}
            elif since > last:
                said = {"outcome": "given_up", "from": stamp(last), "to": stamp(since), "tries": row["tries"]}
                self.trail.alert(self.clock(), f"{source}: the span from {stamp(last)} to {stamp(since)} could not be"
                                               f" read; asked again {row['tries']} times (reread_tries), it is asked no"
                                               " more. `python -m pipeline.past` reads a span by hand")
                # Back to this read's own start if a later page of it is not read: the span given up stays so.
                row.update(read_until=until, moved_by=read, moved_from=since, tries=0)
        self.tables.keep_read_whole(row)
        return said

    def answer(self, answer):
        """What one answer changes, step by step; what each kind of answer does at a step is said in one place,
        `STEPS`. Returns the log's counts."""
        source, address, received = answer["source"], answer["address"], seconds(answer["answered_at"])
        counts, items, digest, form = Counter(), None, None, None
        self.opening(received, counts)
        kind = self.kind(answer)
        steps = STEPS.get(kind, PASSED)
        unchanged, kept, body_id, good = self.not_changed(answer, kind, steps, counts)
        if kind and answer["failure"] is None and (answer["status"] == 200 or unchanged) and body_id is not None:
            items, digest, good = self.opened(answer, kind, steps, body_id, unchanged, kept, counts)
        if steps.ahead and items is not None:
            items, form = steps.ahead(self, answer, items, received, counts)
        # A lookup's and a conditional Source's last good answer gives the next "changed since?": only a readable 200
        # takes its place. A failure keeps it; an unreadable 200 goes itself, or its validator would be sent and a 304
        # to it taken as "nothing changed".
        holds = steps.conditional or self.settings.sources.get(source, {}).get("conditional")
        broken = holds and answer["status"] == 200 and answer["failure"] is None and "unreadable" in counts
        if holds and answer["status"] == 200 and answer["failure"] is None and not broken:
            kept = None
        elif holds:
            kept = self.tables.last_good(source, address, answer["id"])[0]
        windowed = self.settings.sources.get(source, {}).get("windowed")
        # Whether its answers are kept by what they hold: by its kind, a facts Source's by the form read; one not read
        # this time (a failure, a 304) as its form was last read: its kept entries.
        slides = source is not None and not windowed and (
            states.slides(kind, form) if kind != "facts" or form else self.tables.tracked(source, address, answer["id"]))
        # What they hold, read here, outside any transaction.
        bodies = self.entries_of(source, address, answer, kind, counts) if slides else ()
        with self.tables.writing():  # the last of it, and the position with it
            if steps.taken and not steps.taken(self, answer, kind, items, good, received, counts):
                digest = None
            digest = self.accounted(answer, kind, steps, items, digest, good, received, counts)
            if digest and not windowed:
                self.tables.work(address, digest, received)  # a slice of a window has an address that never comes again
            self.tables.move(answer["id"])
            # With the position: what this answer made needless goes from the Fetcher's store.
            if windowed:
                self.tables.keep_since(source, answer["id"], stamp(received - self.settings.number("keep_days") * DAY))
                if (overlap := self.settings.sources[source].get("chain_overlap_seconds")) is not None:
                    self.tables.keep_chain(source, answer["id"], overlap)
            elif source is None and not steps.conditional and not self.tables.wanting(address):
                self.tables.unanswer(address, answer["id"])  # nobody asks for it: this one goes too
            elif slides:
                for sha256, held in bodies:
                    self.tables.keep_entries(source, sha256, held)
                gone = self.tables.keep_states(source, address, answer["id"],
                                               stamp(received - self.settings.number("keep_days") * DAY), broken,
                                               kept, seen=unchanged and good)
                if gone:
                    counts["unchanged_gone"] = gone
            else:
                gone = self.tables.keep_latest(source, address, answer["id"], kept, itself=broken)
                if gone:  # the 304s asked with this unreadable answer's validator, gone with it
                    counts["unchanged_gone"] = gone
        return dict(counts)

    # The steps of `answer` that are the same for every kind.

    def opening(self, received, counts):
        """Before an answer is opened: the start, the cut and what is kept from before it, and what ends now."""
        if self.tables.began() is None:  # the first answer on an empty store: the start, once
            with self.tables.writing():
                self.tables.begin(received)
        self.linking.start, own = self.cut()
        self.look_back(own, received, counts)
        # First: an answer for what ends now is an answer nobody wants. What its Summary calls none and whose tracking
        # ended, and what is keep_days old.
        ended = self.linking.ended(received)
        aged = [incident for incident in self.linking.aged(received) if incident not in ended]
        if ended or aged:
            with self.tables.writing():
                for incident in ended:
                    self.linking.drop(incident, "ended", received)
                for incident in aged:
                    self.linking.drop(incident, "aged", received)
            counts.update({name: len(gone) for name, gone in (("ended", ended), ("aged", aged)) if gone})

    def not_changed(self, answer, kind, steps, counts):
        """Whether an answer is "not changed", the row of its address's last good answer then, the body to open, and
        whether it is good.

        "Not changed" (a 304 to a conditional Source's "changed since?"): its last good answer, which is kept in the
        store while 304s come, stands. Opened again: a facts Source's, and only when what is held changed; and a
        Source's whose body was not kept as the last one worked, so that "not changed" counts as that answer did."""
        source, address, body_id, kept, good = answer["source"], answer["address"], answer["body"], None, False
        unchanged = (kind is not None and (source is not None or steps.conditional) and answer["failure"] is None
                     and answer["status"] == 304)
        if unchanged:
            kept, last = self.tables.last_good(source, address, answer["id"])
            # With no good answer of its address kept, it answered the validator of one that could not be read and
            # went (asked before that one was worked): it says nothing. It ends no row, no lookup's ask.
            good = kept is not None
            again = good and source is not None and self.tables.body_hash(last) != self.tables.last_worked(address)
            body_id = last if steps.reopened or again else None
            if not good:
                counts["says_nothing"] = 1
            elif body_id is None:
                counts["repeat"] = "unchanged"
        return unchanged, kept, body_id, good

    def opened(self, answer, kind, steps, body_id, unchanged, kept, counts):
        """A good answer's body, opened and read as its kind's step says (`STEPS`, `opened`): what it says (None:
        nothing read), its hash as it is worked (None: not kept as the last one worked), and whether it is good."""
        digest, good = self.tables.body_hash(body_id), True
        digest, read, items = steps.opened(self, answer, kind, digest, unchanged, kept, counts)
        if read:
            body = self.tables.body(body_id)
            try:  # around the reader and nothing else: what goes wrong in the store is no unreadable answer
                items = read(body)
                dict.update(counts, getattr(items, "said", {}))  # rows of a whole file passed (`readers.Passed`)
                if getattr(items, "skipped", None):  # entries of a feed that could not be read, passed over
                    counts["skipped"], counts["skipped_why"] = len(items.skipped), items.skipped[0][:SAID_CHARS]
                if getattr(items, "undated", 0):  # entries of a list page kept with no day: theirs was no day
                    counts["undated"] = items.undated
            except Exception as error:
                # It cannot be read: said in the log with why, and passed over. Whatever a reader does with a
                # body nobody foresaw, the answer after it is worked. Its body is not kept as the last one
                # worked: the same broken body again counts again.
                counts["unreadable"], digest, good = error_text(error), None, False
        return items, digest, good

    def accounted(self, answer, kind, steps, items, digest, good, received, counts):
        """In the last write, after what its kind does there: the gathering, the rows of answers in a row, the read
        again, and a feed that gives no entry. Returns `digest`, or None when its body is not kept as worked."""
        source, address = answer["source"], answer["address"]
        gathered = self.linking.gather(received)
        if gathered:
            counts["gathered"] += gathered
        # A Source's answers that cannot be read, in a row: one alert at the set number, none after it, and a good
        # answer ends the row. The records of the CVE list come from one place and are counted as one. An answer that
        # failed on its way is neither: the Fetcher tells of those. Pages are counted as one, as the fault path counts
        # them, so that a good page ends their row too. A whole file whose reader passed rows counts as entries the
        # Processor failed on do, and the body of neither is kept as the last one worked, as one that cannot be read
        # is not: the same bytes again, or "not changed", are opened and counted again, so a file whose odd row stays
        # reaches the alert. A later page of a read that is no window counts in a row of its own (`counted`).
        name = self.counted(answer) if source is not None else steps.row(self, address) if steps.row else None
        if name and ("unreadable" in counts or "failed_entries" in counts or "passed" in counts):
            # The last one's words, made only for the alert.
            last = lambda: counts.get("unreadable") or (  # noqa: E731
                f"{counts['failed_entries']} entries the Processor failed on" if "failed_entries" in counts
                else f"{counts['passed']} rows passed, the first: {counts['passed_why']}")
            self.in_a_row(name, lambda row: f"{name}: {row} answers in a row that cannot be read; the last:"
                                            f" {last()} ({address})")
            digest = None
        elif name and good:
            self.tables.read(name)
        said = self.read_whole(answer, good)
        if said:
            counts["read_again"] = said
        # A feed that gave many entries and now gives none, while it still answers and can be read: one alert at the
        # set number of such answers in a row, and one when entries come again. An answer not opened (the same bytes
        # as the last, or "not changed") counts as the last one opened.
        same = counts.get("repeat") in ("body", "unchanged")
        if same and source is not None:
            # The body worked last holds no entry with no date (one that does is never kept as worked): an answer
            # that is that body again is an answer with none, and ends the Source's row of answers that hold one.
            self.tables.read(f"{self.counted(answer)}: no_date")
        if kind in FEEDS and answer["failure"] is None and "unreadable" not in counts and (items is not None or same):
            most, none, before = self.tables.gave(
                source, None if items is None else len(items) + counts.get("skipped", 0))
            after = self.settings.number("emptied_alert_after")
            if most >= self.settings.number("emptied_entries") and none == after:
                self.trail.alert(self.clock(), f"{source}: {none} answers in a row hold no entry, from a feed that"
                                               f" gave {most} in one answer; it answers and can be read ({address})")
            elif most >= self.settings.number("emptied_entries") and not none and before >= after:
                self.trail.alert(self.clock(), f"{source}: gives entries again, after {before} answers in a row"
                                               f" that held none ({address})")
        return digest

    # How each kind's body is opened (the `opened` column of `STEPS`): each returns the body's hash as it is worked,
    # the reader of its body (None: it is not read), and what it says when no reader reads it (a page's text).

    def same_body(self, address, digest, counts):
        """The same body as last time: not opened."""
        if digest != self.tables.last_worked(address):
            return False
        counts["repeat"] = "body"
        return True

    def held_again(self, address, digest, held, unchanged, counts):
        """Opened also when the body is the one worked last: what it says is kept only of what is held, and an
        Incident may have taken hold of a CVE (or a story) since. Read outside any transaction. What is worked is the
        body with what was held (for a signal, what may be looked up): a 304 opens the same body again only when that
        changed. Returns that hash, and whether it is a 304 whose body is not opened."""
        digest = hashlib.sha256(digest + " ".join(sorted(held)).encode()).digest()
        if unchanged and digest == self.tables.last_worked(address):
            counts["repeat"] = "unchanged"
            return digest, True
        return digest, False

    def opened_facts(self, answer, kind, digest, unchanged, kept, counts):
        """A facts Source's body, with what is held (`held_again`). A facts Source may name its own reader (EPSS's,
        Nuclei's)."""
        held = self.tables.held()
        digest, same = self.held_again(answer["address"], digest, held, unchanged, counts)
        if same:
            return digest, None, None
        reader = readers.FACTS.get(self.settings.sources[answer["source"]].get("reader"), readers.facts)
        return digest, lambda body: (*reader(body, held), body), None  # the body for the EPSS day (`risen`)

    def opened_gated(self, answer, kind, digest, unchanged, kept, counts):
        """A change list's, a signal's or a notice log's body, with what may be looked up (`held_again`)."""
        digest, same = self.held_again(answer["address"], digest, self.tables.gated(self.gate()), unchanged, counts)
        return digest, None if same else READERS[kind], None

    def opened_lookup(self, answer, kind, digest, unchanged, kept, counts):
        """A lookup's body, read whatever it is: its rows are kept as last said."""
        row = self.tables.lookup_at(answer["address"])
        return digest, readers.LOOKUPS[self.settings.sources[row["source"].split("/")[0]][
            "lookup_once_reader" if row["source"].endswith("/once") else "lookup_reader"]], None

    def opened_page(self, answer, kind, digest, unchanged, kept, counts):
        """A page, worked from the Fetcher's Markdown, never from the HTML (but `as_received`)."""
        if self.same_body(answer["address"], digest, counts):
            return digest, None, None
        if answer["markdown"] is None:
            items = self.plain_text(answer)  # a plain-text answer is the page as it came
            if items is None:
                items = self.json_text(answer["address"], answer)  # a named address's JSON answer is its page, whole
            items = self.by_rule(items, counts)
            if items is None:
                counts["unconverted"] = 1
        else:
            items = self.tables.markdown(answer["markdown"])
        return digest, None, items

    def opened_source(self, answer, kind, digest, unchanged, kept, counts):
        """A Source's body, and a CVE record's, by its kind's reader (`READERS`); a kind with no reader yet is
        passed."""
        if self.same_body(answer["address"], digest, counts) or kind not in READERS:
            return digest, None, None
        own = self.settings.sources.get(answer["source"], {})  # a feed-kind Source may name its own reader
        read = readers.NAMED[own["reader"]] if own.get("reader") else READERS[kind]
        # A list page: its Markdown copy, as its entry says; the page as received with it, for the one reader that
        # finds a time in the markup.
        if own.get("reader") in readers.COPIED:
            read = lambda body: readers.COPIED[own["reader"]](  # noqa: E731
                self.copied(answer, kept if unchanged else None), own, body)
        return digest, read, None

    # What each kind does with what it says before the last write, in transactions of its own (the `ahead` column of
    # `STEPS`): each returns what is left of it for the last write, and the form a facts Source's reader gave.

    def ahead_notices(self, answer, items, received, counts):
        counts.update(self.noticed(answer["source"], items, received))
        return None, None

    def ahead_facts(self, answer, items, received, counts):
        source = answer["source"]
        form, items, body = items
        if form == "rows":
            # What a reader tells of the file itself (EPSS's model and day, Nuclei's lines passed): the log's
            # alone; a distribution's rows passed count toward the alert too (below). Not Counter.update: it
            # adds, and a text is no count.
            dict.update(counts, getattr(items, "said", {}))
            if getattr(items, "stated", None) is None:
                counts.update(self.told(source, items))
            else:  # its rows and what it states of itself in one commit: no day labels other values
                with self.tables.writing():
                    counts.update(self.told(source, items, one=True))
                    self.tables.keep_stated(source, json.dumps(items.stated, ensure_ascii=False))
                self.alive()
                if self.settings.sources[source].get("reader") == "epss":
                    self.risen(body, items.stated)
            items = None
        elif form == "advisories":  # a window's: of every CVE it names, never "what it no longer says"
            dict.update(counts, items.said)  # advisories passed: toward the alert, as rows passed
            counts.update(self.advised(source, items, received))
            items = None
        return items, form

    def risen(self, body, stated):
        """FIRST's EPSS file of a day later than every one kept: compared whole with the day before's in memory, outside
        any transaction; then the file, the day's row and its risers in one small transaction, and the day in the
        trail. The same day opened again (a facts body is opened again whenever what is held changed), or an older
        one: nothing. No rise on a day whose day before has no file kept ("first": none kept at all, "gap"), whose
        model is not the day before's ("model"), or whose movers (scored on both days, up or down by epss_mass_delta
        or more) reach epss_mass_movers ("mass"). A riser: scored on both days, up by epss_record_rise or more over
        the day before and over its highest score in the files kept before the day (at most epss_history_days)."""
        score_date, model = stated["score_date"], stated["model_version"]
        try:
            day = score_day(score_date)
        except ValueError:  # the reader takes any day the first line states: one that is no date compares nothing
            self.trail.event(self.clock(), "epss_day", score_date=score_date, compared="no date in score_date")
            return
        kept = self.tables.epss_kept()
        days = {one: score_day(one) for one in kept}
        if any(other >= day for other in days.values()):
            return
        history = self.settings.number("epss_history_days")
        older = sorted(kept, key=days.get, reverse=True)
        before = older[0] if older and days[older[0]] == day - timedelta(days=1) else None
        up = down = None
        risers = []
        if not kept:
            no_rise = "first"
        elif before is None:
            no_rise = "gap"
        else:
            today, was = readers.epss_scores(body), readers.epss_scores(self.tables.epss_body(before))
            self.alive()
            delta, rise = self.settings.number("epss_mass_delta"), self.settings.number("epss_record_rise")
            up, down, high = 0, 0, {}
            for cve, (now, _) in today.items():
                if cve in was:
                    moved = now - was[cve][0]
                    up, down = up + (moved >= delta), down + (-moved >= delta)
                    if moved >= rise:
                        high[cve] = was[cve][0]
            no_rise = "model" if kept[before] != model else "mass" if up + down >= self.settings.number(
                "epss_mass_movers") else None
            if no_rise is None and high:
                for other in older[1:history]:  # the day before's is read above; only for those that rose over it
                    for cve, (score, _) in readers.epss_scores(self.tables.epss_body(other), high).items():
                        high[cve] = max(high[cve], score)
                    self.alive()
                risers = sorted((cve, was[cve][1], today[cve][1], before) for cve in high
                                if today[cve][0] - high[cve] >= rise)
        with self.tables.writing():  # with this day's, the newest epss_history_days stay
            self.tables.keep_epss_day((score_date, model, up, down, len(risers), no_rise), body, risers,
                                      older[history - 1:])
        self.trail.event(self.clock(), "epss_day", score_date=score_date, model_version=model, up=up, down=down,
                         risers=len(risers), no_rise=no_rise)

    def ahead_entries(self, answer, items, received, counts):
        # A large log: each of its entries not worked yet in a short transaction of its own, the oldest first.
        source = answer["source"]
        reached = readers.when(self.tables.cursor(source) or "")  # by time, not by how the time is spelled
        items = [item for item in items if reached is None or readers.when(item[0]) > reached]
        early = 0  # the entries before the start's day: passed over, in one transaction
        while early < len(items) and self.linking.before(readers.when(items[early][0])):
            early += 1
        if early:
            with self.tables.writing():
                self.tables.reach(source, items[early - 1][0])
            counts["before"] += early
        for entry, named, updated in items[early:]:
            asked = set(self.linking.asked)
            try:
                with self.tables.writing():
                    for cve, date in named:
                        counts[self.linking.named_new(cve, date, received, named=True)] += 1
                    for cve, date in updated:
                        counts[self.linking.named_updated(cve, date, received)] += 1
                    # With the entry, not later: which Products changed is only remembered until then.
                    gathered = self.linking.gather(received)
                    if gathered:
                        counts["gathered"] += gathered
                    self.tables.reach(source, entry)
            except sqlite3.OperationalError:
                raise
            except Exception as error:
                # One entry the Processor fails on is passed over for good (the cursor moves past it), so that
                # it does not stop the log's every later entry; said in the log and as an event.
                self.linking.asked = asked  # what the entry asked for was undone with it
                with self.tables.writing():
                    self.tables.reach(source, entry)
                counts["failed_entries"] += 1
                self.trail.event(self.clock(), "failed", answer=answer["id"], entry=entry,
                                 error=traceback.format_exc())
            counts["entries"] += 1
            self.alive()
        return None, None

    # What each kind does in the last write, the one that moves the position (the `taken` column of `STEPS`): each
    # returns False when its body is not kept as the last one worked.

    def taken_signal(self, answer, kind, items, good, received, counts):
        if items is not None:
            counts.update(self.signalled(answer["source"], items, received))
        return True

    def taken_lookup(self, answer, kind, items, good, received, counts):
        # A 304 that says nothing leaves the ask as it is.
        dict.update(counts, {"lookup": "asking"} if "says_nothing" in counts else
                    self.looked(answer["address"], answer, items, received, "unreadable" in counts))
        return True

    def taken_items(self, answer, kind, items, good, received, counts):
        """Each of its items, as its kind's `each` says."""
        if items is None:
            return True
        source, address, each, worked = answer["source"], answer["address"], STEPS[kind].each, True
        counts["items"] = len(items)
        for item in items:
            counts[each(self, source, item, received)] += 1
        if counts[AWAITS]:
            # An entry waits for its page to state its day: this body is not kept as the last one worked, so
            # the feed's next answer opens it again, the same bytes or "not changed", and the entry is taken
            # by its page's day then (or its page asked again).
            worked = False
        if source is not None:
            # An entry whose date is found nowhere is not taken, and so that it is not silent (a list whose day column
            # changed would give nothing with no other sign) the answers of a Source that hold one count in a row of
            # their own, apart from the answers that cannot be read: one alert at the set number, none after it, and
            # an answer with none ends the row. Its body is not kept as the last one worked: the same bytes again are
            # opened and counted again.
            if counts[UNDATED]:
                worked, row = False, self.counted(answer)
                self.in_a_row(f"{row}: no_date", lambda _: f"{row}: {self.settings.number('unreadable_alert_after')}"
                                                           f" answers in a row hold an entry with no date, which is"
                                                           f" not taken; the last: {counts[UNDATED]} of"
                                                           f" {len(items)} entries ({address})")
            else:
                self.tables.read(f"{self.counted(answer)}: no_date")
        return worked

    def taken_record(self, answer, kind, items, good, received, counts):
        if items is not None:
            counts[self.linking.record(items, received)] += 1
        # Whether what came ends the record's asking, and the log's account of it.
        said = self.linking.answered(cve_of(answer["address"]), answer["status"], seconds(answer["asked_at"]),
                                     good, "unreadable" in counts)
        if said:
            counts["record"] = said
            if said["outcome"] in ("ended_by_age", "given_up"):
                counts[said["outcome"]] += 1
        return True

    def taken_page(self, answer, kind, items, good, received, counts):
        address, worked = answer["address"], True
        if items is not None:
            # Its own body: a page's answer is never "not changed" (`not_changed`: no Source, no lookup).
            raw, undated = self.as_received(address, answer["body"]), self.linking.undated
            made = self.linking.page(address, items, received, answer["came_from"], raw)
            counts[made] += 1
            if raw is not None:
                self.unstated(address, self.linking.undated > undated)
            if made in (OLD, BEFORE):
                worked = False  # its item went and the page with it: asked again, the same bytes are read as new
        if self.linking.heard(address, received):
            counts["named_answer"] = 1
        return worked


# What each kind of answer does at each step of `Processor.answer`, in one place:
#   opened       how its body is opened and read (`Processor.opened`);
#   ahead        what is done with what it says before the last write, in transactions of its own;
#   taken        what is done with it in the last write, the one that moves the position;
#   each         for `taken_items`: what one of its items is made into;
#   row          an Asked address's kind: the name its answers that cannot be read are counted under in a row;
#   conditional  asked "changed since?" with no Source (a lookup): a 304 is "not changed", and its last good
#                answer is kept as a conditional Source's is;
#   reopened     a 304's last good body is matched again when what it is matched against changed.
Steps = namedtuple("Steps", "opened ahead taken each row conditional reopened",
                   defaults=(None, None, None, None, False, False))
STEPS = {
    "facts": Steps(Processor.opened_facts, Processor.ahead_facts, Processor.taken_items,
                   lambda self, source, story, received: self.linking.points(*story), reopened=True),
    "change-list": Steps(Processor.opened_gated, taken=Processor.taken_signal, reopened=True),
    "signal": Steps(Processor.opened_gated, taken=Processor.taken_signal, reopened=True),
    "notice-log": Steps(Processor.opened_gated, Processor.ahead_notices, reopened=True),
    "lookup": Steps(Processor.opened_lookup, taken=Processor.taken_lookup, row=Processor.lookup_name,
                    conditional=True),
    "page": Steps(Processor.opened_page, taken=Processor.taken_page, row=lambda self, address: "page"),
    "record": Steps(Processor.opened_source, taken=Processor.taken_record, row=lambda self, address: RECORD),
    "cve-list": Steps(Processor.opened_source, Processor.ahead_entries),
    "attack-listing": Steps(Processor.opened_source, taken=Processor.taken_items,
                            each=lambda self, source, row, received: self.linking.listed(row, received)),
    "nvd": Steps(Processor.opened_source, taken=Processor.taken_items,
                 each=lambda self, source, row, received: self.linking.scored(row, received)),
    "stories": Steps(Processor.opened_source, taken=Processor.taken_items,
                     each=lambda self, source, story, received: self.linking.story(source, *story, received)),
    "repositories": Steps(Processor.opened_source, taken=Processor.taken_items,
                          each=lambda self, source, found, received: self.linking.repository(source, found, received)),
} | dict.fromkeys(FEEDS, Steps(Processor.opened_source, taken=Processor.taken_items,
                               each=lambda self, source, entry, received: self.linking.entry(source, entry, received)))
PASSED = Steps(Processor.opened_source)  # a kind named nowhere: a kind with no reader yet, passed


def words(path):
    """The hand-kept list that lets a story through: a word or phrase a line; a line that starts with # is a note."""
    if path is None:
        return []
    try:
        lines = path.read_text("utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise SettingsError(f"story_words: {error}") from None
    listed = [(n, line.strip()) for n, line in enumerate(lines, 1) if line.strip() and not line.lstrip().startswith("#")]
    for n, line in listed:
        if line.startswith('"') != line.endswith('"') or line == '"':  # a quote left open matches almost nothing
            raise SettingsError(f"story_words: line {n} {line!r} has one double quote; a word in quotes needs both")
    return [line for _, line in listed]


def open(settings_path, clock):
    settings = Settings(settings_path)
    for name, source in settings.sources.items():
        if source["kind"] is None:  # what its items are to the Board cannot be guessed
            raise SettingsError(f"source {name!r}: no kind")
    listed = words(settings.story_words)
    news_hosts, cnas = for_mentions(settings)  # read before the store is opened, as the Summarizer reads them
    return Processor(settings, Store(settings.store, settings.number("store_wait_seconds")),
                     Trail(settings.log_dir / "processor", settings.number("log_days")), clock, listed, news_hosts, cnas)
