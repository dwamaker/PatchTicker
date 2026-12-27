"""Linking: what one item does to what is held.

Filtered by date, stored as a new Incident, or compared with what is kept of the same item and the Incident updated.
"There" is found by keys: the CVE ids an item names (in its entry and on its page) and its address. An item is a
Mention of every Incident its keys lead to; each CVE is in one Incident. Nothing here asks what a text means, and
nothing that was dropped is remembered."""

import hashlib
import html
import json
import re
from urllib.parse import urlsplit

from pipeline.brief import RECORD  # the Source a CVE record's Mention is filed under
from pipeline.pacing import host_of, url_key
from pipeline.processor import readers
from pipeline.records import cve_of
from pipeline.settings import DAY

# What became of an item, as the log counts it. Started: it started an Incident. Joined: new, and a Mention or a fact
# of an Incident that was there. Updated: it changed. The rest is dropped, each by its reason.
OLD, STARTED, UPDATED, REPEAT, UNHELD, REJECTED = "old", "started", "updated", "repeats", "unheld", "rejected"
UNTAKEN, POINTS, JOINED = "untaken", "points", "joined"
BEFORE, ASKED = "before", "asked"  # dated before the start's day; a record asked for
# An entry with no date of its own: its page is where its day is, and has not stated it yet (asked, and the entry not
# taken until it does); or its date is found nowhere, and it is not taken.
AWAITS, UNDATED = "awaits_page", "no_date"
OLDER = "older"  # a record older than the one kept
NAMED = "named"  # a page kept only because the Summarizer named it
LINK = re.compile(r"https?://[^\s<>()\[\]\"']+")  # an address in a text or in Markdown
# A story, an article; and, as a trial, a post of the mailing list and a repository: its Incident holds a CVE only
# until the CVE's record is there. A round-up holds none at any time (`place`); a notice keeps its CVEs. A notice the
# Summarizer judged a discussion holds them as an article does (`kind`).
WRITTEN = ("stories", "news", "mailing-list", "repositories", "discussion")
KEV, NVD = "kev", "nvd"  # what a fact about a CVE is filed under: the catalog's row, NVD's row


def landing_key(landed):
    """Where a page landed, by `url_key`; None for none, and for a site's root, which is never one advisory: a lone
    redirect to a home page joins nothing."""
    if not landed:
        return None
    try:
        root = not urlsplit(landed.strip()).path.strip("/")
    except ValueError:
        return None
    return None if root else url_key(landed)


def digest(extract):
    return hashlib.sha256(json.dumps(extract, ensure_ascii=False, sort_keys=True).encode("utf-8")).digest()


# The kinds of item whose own date keeps a CVE of long ago as news: an official or vendor notice.
# A news item naming only such CVEs is itself the Incident (by its
# address, holding none of them: a page names CVEs in passing too), and a repository alone starts nothing at any age
# of the CVE (`place`). Any other item naming only such CVEs is dropped there, and keeps nothing (`dated`).
DATED = ("notice", "national-notice")
AHEAD = 14 * 3600  # how far ahead of UTC a calendar day begins: a day alone further ahead has begun nowhere
NONE = ("", "n/a", "na", "-", "unknown", "unspecified")  # what a record writes for a vendor or a product it does not name


def folded(name):
    """One spelling of a vendor's or a product's name: its HTML entities read, one letter case, and every stretch of
    spaces and punctuation one space. `+` and `#` stay, so that C, C++ and C# are three: a fold without them made
    `mongodb:c#_driver` and `mongodb:c_driver` one in the run over the live site's 4,995 record ids."""
    text = html.unescape(str(name or "")).casefold()
    return " ".join("".join(ch if ch.isalnum() or ch in "+#" else " " for ch in text).split())


def product(facts):
    """The Product a record names, "vendor:product" in one folded spelling: the first it lists, or None. The vendor
    is part of it: one product name under two vendors is two Products."""
    for one in facts.get("products") or ():
        name = lambda value: "" if " ".join(str(value or "").split()).lower() in NONE else folded(value)
        if name(one["product"]):  # "n/a" is how many records say there is none
            return f"{name(one.get('vendor'))}:{name(one['product'])}"
    return None


def stripped(text, patterns):
    """A page's Markdown without what the patterns match, and without the empty space that leaves."""
    for pattern in patterns:
        text = pattern.sub("", text)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(line.rstrip() for line in text.splitlines())).strip() + "\n"


class Linking:
    def __init__(self, tables, settings, words=()):
        """`words`: the hand-kept list that lets a story through."""
        self.tables, self.settings = tables, settings
        self.keep = settings.number("keep_days") * DAY
        self.touched = set()  # the Products whose CVEs changed since gathering was last looked at
        self.respell()
        self.now = None  # the Processor's clock while it works an answer: a record's asking is counted from it
        self.start = None  # the cut: midnight of the day the Processor started on, by day_utc_offset_hours
        self.asked = set()  # the CVEs whose records were asked for since the runner last looked, for its log
        self.linked = 0  # items that joined an Incident by an address they link to, for the runner's log
        self.undated = 0  # pages on which a Source's `page_published` found no day, for the runner's log
        self.parted = []  # (a story's or an article's Incident, the CVE that left it), until its items are placed again
        self.joining = []  # the CVEs whose kept record now applies to an Incident, until the items it cites are placed
        of = lambda kind: [name for name, source in settings.sources.items() if source["kind"] == kind]
        self.stories = of("stories")
        self.pieces = of("notice") + of("national-notice") + of("news")  # a vendor's notice, an article
        self.news = {host_of(settings.sources[name]["address"]) for name in of("news")}
        # A word counts where a word starts: "exploit" finds "exploited", "rce" does not find "source". A space in a
        # phrase also finds a hyphen, as links and some titles write it ("supply-chain").
        # In double quotes a word is that word and no longer one: '"hack"' does not find "hacker" or "hackathon".
        def pattern(word):
            whole = len(word) > 2 and word[0] == word[-1] == '"'
            return re.escape(word[1:-1] if whole else word).replace(r"\ ", "[ -]") + ("(?![a-z0-9])" if whole else "")

        self.words = re.compile("(?<![a-z0-9])(?:" + "|".join(map(pattern, words)) + ")", re.IGNORECASE) if words else None

    # Asked addresses.

    def ask(self, address):
        """Writes until when the address is fetched: the latest end among the Incidents that want it, each counted
        from its own start, `track_days` or at the urgent level `track_days_urgent`. Nobody wants it: asked no more."""
        end = self.tables.end(address, self.settings.number("track_days"), self.settings.number("track_days_urgent"))
        cve = cve_of(address)
        if self.tables.waiting(address) and (end is None or end < self.now):
            # Named, its answer still to come, and tracked no more (or never): asked as a named page, its end fixed
            # when that began. A tracked address is one whose Asked end has not come.
            until = self.tables.wait_until(address, self.now + self.settings.number("page_wait_seconds"))
            self.tables.store.ask(address, self.settings.number("page_retry_seconds"), until)
            if end is None:
                self.tables.unanswer(address)
        elif end is None:
            self.tables.store.unask(address)
            if not self.tables.named_answer(address):  # what was read of a named page stays for the Summarizer
                self.tables.forget(address)
            self.tables.unanswer(address)
            if cve:
                self.tables.unask_record(cve)
        # A record is asked for when it is named (fetch_record), never by tracking; an address with no page of its
        # own is never asked of the Fetcher (it would answer its thread's whole page), and what was asked of it
        # before its host's entry said so is asked no more.
        elif not cve and self.limited(address):
            self.tables.store.unask(address)
        elif not cve:
            self.tables.store.ask(address, self.settings.number("track_interval_seconds"), end)

    def fetch_record(self, cve, updated, at, received):
        """Asks for a held CVE's record: named by the CVE list (`updated`, its dateUpdated; `at`, when that log answer
        came), or with no naming when an Incident takes a CVE whose record is not kept. Nothing is asked when what is
        kept is already the record as named. The end is a safety net, counted from the Processor's own clock: the
        asking ends by what arrives (`answered`)."""
        if updated is not None:
            kept = self.tables.record_updated(cve)
            if kept is not None and kept >= updated - self.settings.number("record_date_slack_seconds"):
                asking = self.tables.record_ask(cve)
                if asking and (asking[0] is None or kept >= asking[0] - self.settings.number("record_date_slack_seconds")):  # one opened by a hold just before
                    self.tables.store.unask(readers.record_address(cve))
                    self.tables.unask_record(cve)
                    self.asked.discard(cve)
                return REPEAT
        self.tables.ask_record(cve, updated, at)
        self.asked.add(cve)
        self.tables.store.ask(readers.record_address(cve), self.settings.number("record_retry_seconds"),
                              max(self.now or received, received) + self.settings.number("record_wait_seconds"),
                              rests=False)  # a refused record is asked on: a week's rest would outlast its asking
        return ASKED

    def answered(self, cve, status, asked_at, good, unreadable):
        """Whether an answer of a CVE's record ends its asking: it is the record as named (its own dateUpdated, within
        a second), or a request made record_retry_seconds after the naming brought it anyway (the two dates may never
        agree); with no naming, any good answer. A 404 of a CVE no list named ends it at once (the list's naming asks
        again); a 404 of a named one, and a record that cannot be read, count toward record_tries. Anything else (a
        refusal, an outage, no answer) counts nothing. Returns the log's account of it (the outcome, the tries, the
        naming's date and when it came, the kept record's date, when it was asked, the status), or None when nobody
        was asking."""
        tables, asking = self.tables, self.tables.record_ask(cve)
        if asking is None:
            return None
        updated, at, tries = asking
        kept = tables.record_updated(cve)
        said = {"named": updated, "named_at": at, "kept": kept, "asked_at": asked_at, "status": status}
        why = "ended"
        if good:
            if updated is not None and not (kept is not None and kept >= updated - self.settings.number("record_date_slack_seconds")):
                if asked_at < at + self.settings.number("record_retry_seconds"):
                    return {"outcome": "asking", "tries": tries} | said
                why = "ended_by_age"
        elif status == 404 and at is None:  # no list named it: the list's naming asks again
            why = "ended_404"
        elif unreadable or status == 404:
            tries = tables.record_failed(cve)
            if tries < self.settings.number("record_tries"):
                return {"outcome": "asking", "tries": tries} | said
            why = "given_up"
        else:
            return {"outcome": "asking", "tries": tries} | said
        tables.store.unask(readers.record_address(cve))
        tables.unask_record(cve)
        return {"outcome": why, "tries": tries} | said

    def before(self, date):
        """Whether an item's own date is before the day the Processor started on: then it starts and joins nothing."""
        return date is not None and self.start is not None and date < self.start

    def came(self, date, received):
        """An item's own date as it is kept. One after the answer came is the time it came. A day alone stays the
        day it is while that day has begun somewhere on earth (a feed of a zone ahead of UTC writes tomorrow's day);
        one further ahead (a slip of the feed's, which would stand above everything on the Board) is the day the
        answer came."""
        if date is None or date <= received:
            return date
        if isinstance(date, readers.Day):
            return date if date - received <= AHEAD else readers.Day(received - received % DAY)
        return received

    def gate(self, date, received):
        """Whether an item with this own date is not taken, and why: OLD (further back than keep_days), BEFORE (before
        the day the Processor started on), or None when it is taken."""
        if date is not None and received - date > self.keep:
            return OLD
        return BEFORE if self.before(date) else None

    def by_page(self, source, date, address):
        """A notice's own date as its page says it, where the page's host has an entry saying where its pages state the
        time they were published (`page_published`): such a host's feed dates a notice by its last revision, and an
        old notice revised today is no news. Only an item of a notice Source: a story or an article at the same
        address keeps its own date. The time is the page's, as it states it (kept with the page, `page.published`): no
        time is made up. A page that states a day alone gives a `readers.Day`: the notice is dated at that day, a day
        alone. With no page kept, or one that states no time, the date stays as it is."""
        if not self.states(source, address):
            return date
        stated = self.tables.published(address)
        return date if stated is None else readers.stated(stated)

    def states(self, source, address):
        """Whether an item's page is where its date is: an item of a notice Source whose page's host has an entry
        saying where its pages state the time they were published (`page_published`)."""
        return bool(address and self.settings.sources.get(source, {}).get("kind") == "notice"
                    and self.settings.page_published(host_of(address)) is not None)

    def retire(self, source, id, address, received, ask=True):
        """An item taken before its page was read, which its own date as the page says it would not have been taken
        with: it goes as if it had not been taken. An Incident it only joined keeps its number, its Summary and its
        tracking: the item is its Mention no more, and it is shown only by what it still holds (a notice's entry puts
        an Incident on the Board). An Incident it is the own item of is placed again without it. Its hash stays, so
        the same entry read again is a repeat, and nothing is asked for it again until its entry changes. `ask`:
        whether its address's asking is written again now (nobody wants it: its kept page is forgotten); the caller
        that may place it once more writes it after that."""
        tables = self.tables
        held = tables.incidents_of_item(source, id)
        for incident, own in held:
            if not own:
                tables.unmention(incident, source, id, address)
        tables.take_out(source, id)  # first: what `unshow` may place again never meets the item
        for incident, own in held:
            if not own and tables.address(incident) is not None:
                self.unshow(incident, received)
            elif own and tables.address(incident) is not None:  # not gone already with another of its items
                self.rebuild(incident, received)
        if ask:
            self.ask(address)
        self.settle(received)

    def unshow(self, incident, received):
        """A notice's entry that showed the Incident is its notice no more (it went, or was judged a discussion). First
        what it dated goes: a CVE whose record is no news, while nothing else the Incident holds has a new date of its
        own, is let go of as when its record came (`apply`). Then the Incident is shown no more when nothing it holds
        shows it, no CVE's record, no entry of a notice Source, no listing as attacked (of any age: what another thing
        may have shown stays shown)."""
        tables = self.tables
        for cve in tables.cves_of(incident):
            if tables.address(incident) is None:  # gone: started as a CVE it let go of (`release`)
                return
            if self.stale(cve, received) and not self.dated(incident, received):
                self.release(incident, cve, received)
        if tables.address(incident) is None:
            return
        if not (any(other == RECORD or self.kind(other, item) == "notice" for other, item, *_ in tables.items_of(incident))
                or any(tables.fact(cve, KEV) for cve in tables.cves_of(incident))):
            tables.hide(incident)

    def limited(self, address):
        """Why the address is never asked for by the Processor as a page, or None: "limited", it is on a host with a
        documented limit (an API whose answers are Sources', and the limit is theirs); "no_page", on a host whose
        addresses have no page of their own (a forum: a post's address answers its thread's whole page)."""
        return self.settings.unasked(host_of(address))

    def unask_hosts(self):
        """At a start, before anything else is worked. A host's entry may say now what it did not when the store last
        worked: that no address of it is asked as a page (`limited`). What the store holds there from before ends
        here, in one place: each naming that waits for its answer has it at once, as one named now has (`name`), and
        then each asking ends (`ask`: what nobody wants is forgotten as ever, what an Incident wants keeps its kept
        page). Never a CVE's record nor a lookup. After it none can come to be: `ask`, `name` and `entry` make
        none at such a host. Returns (the askings ended, the namings answered), for the log."""
        tables = self.tables
        waiting = [address for address, _ in tables.waits() if self.limited(address)]
        for address in waiting:  # first: an asking is written again for an address that still waits
            tables.answer_named(address, self.now, tables.page(address) is not None)
        asked = [address for address, *_ in tables.store.asked(0)
                 if self.limited(address) and not cve_of(address) and not tables.lookup_at(address)]
        for address in asked:
            self.ask(address)
        return len(asked), len(waiting)

    def want(self, incident, address):
        """The Incident wants this address fetched for as long as it is tracked. Never one on a host with a documented
        limit. One on a host whose addresses have no page of their own is wanted and never fetched (`ask`): the want
        holds what is kept at the address for as long as the Incident stands (a post's own text, `whole`)."""
        if self.limited(address) == "limited":
            return
        self.tables.want(incident, address)
        self.ask(address)

    def drop(self, incident, why, at):
        """The Incident goes, and with it every Asked address nobody else wants; `why` is kept (`Tables.gone`)."""
        addresses = self.tables.wants_of(incident)
        self.tables.drop(incident, why, at)
        for address in addresses:
            self.ask(address)

    # The pages the Summarizer names.

    def name(self, address):
        """A page the Summarizer named, to be read for a Summary: asked for until its first answer, with
        page_retry_seconds and an end page_wait_seconds from now. A page kept already, and one on a host with a
        documented limit (never asked this way), a CVE's record (read from the kept record, never as a page) and one
        resting after refusals (refused already) have had their answer at once; one an Incident tracks anyway gets no
        Asked address of its own while it is tracked. Named again, an answer with text is kept from this naming on,
        and an answer with no text (a refusal, an outage) goes and the page is asked for anew. It marks no Incident
        and joins nothing. Returns what became of it, for the log."""
        tables = self.tables
        if tables.waiting(address):  # first: an answer's row is looked at only when nothing waits
            return "again"  # it waits for its answer: asked once
        answered = tables.named_answer(address)
        if answered and answered[1]:
            tables.answer_named(address, self.now, True)
            return "again"  # it had its answer
        if answered:
            tables.unname(address)
        if tables.page(address) or self.limited(address) or cve_of(address):
            tables.answer_named(address, self.now, tables.page(address) is not None)
            return "kept" if tables.page(address) else self.limited(address) or "record"
        if tables.resting(address, self.now):  # refused already: its next answer would come only after the rest
            tables.answer_named(address, self.now, False)
            return "resting"
        tables.wait(address, self.now)
        self.ask(address)
        return ASKED if tables.wait_until(address) is not None else "tracked"

    def heard(self, address, received):
        """An answer of an address was worked: for a named page waiting for it, whatever it was (a page, a refusal, a
        request that failed), it is the answer, and the page is asked for no more unless an Incident tracks it."""
        tables = self.tables
        if not tables.waiting(address):
            return False
        tables.answer_named(address, received, tables.page(address) is not None)
        self.ask(address)  # tracked: its tracking as it was, whatever its end; else asked no more
        return True

    def due(self):
        """The named addresses waiting for their answer that the clock has moved past, read only: (the address,
        "named_asked") for one whose tracking has ended, to be asked as a named page from now; (the address,
        "named_unanswered") for one whose asking as a named page ended with no answer stored, which has had its
        answer with no text. Nothing waits for ever."""
        tables, due = self.tables, []
        for address, until in tables.waits():
            if until is None:
                end = tables.end(address, self.settings.number("track_days"), self.settings.number("track_days_urgent"))
                if end is None or end < self.now:
                    due.append((address, "named_asked"))
            elif until < self.now and not tables.unworked(address):
                due.append((address, "named_unanswered"))
        return due

    def overdue(self, address, what):
        """What `due` found, done."""
        if what == "named_unanswered":
            self.tables.answer_named(address, self.now, self.tables.page(address) is not None)
        self.ask(address)

    def page_of(self, source, address):
        """The kept page whose CVEs are an item's keys too. None for a repository's, whose page is never read, unless
        an Incident wants that address anyway: a page kept only because it was named is no item's page."""
        if self.settings.sources.get(source, {}).get("kind") == "repositories" and not self.tables.wanting(address):
            return None
        return self.tables.page(address)

    def keyed(self, source, address):
        """The kept page an item is placed by (`page_of`). None for a Source whose entry is the whole of what its
        address says (`whole`): the entry speaks. What is kept at its address is its own words of before, or a
        thread's whole page kept before the host's entry said its addresses have none: neither names anything of
        it."""
        whole = self.settings.sources.get(source, {}).get("reader") in readers.WHOLE
        return None if whole else self.page_of(source, address)

    def ended(self, received):
        """The Incidents whose Summary says they are none and whose tracking has ended: they are dropped now. Until
        then the "no" is kept with the Incident, so that an article a feed lists for a day is not stored and
        summarized again at every read; collected again after that, it is new."""
        return self.tables.called_none(received, self.settings.number("track_days"),
                                       self.settings.number("track_days_urgent"))

    def aged(self, received):
        """The Incidents that are `keep_days` old, by the measure an item is ("an Incident is kept 90 days by the same
        measure as an item"): its own date, the Published time, is more than keep_days back, and nothing it holds
        would still be taken as new: no listing as attacked and no official or vendor notice within keep_days (`dated`),
        no record of one of its CVEs that is still news. So what is dropped here is not started again by the next
        answer that names it: an item is told old by the same dates."""
        tables = self.tables
        return [incident for incident in tables.aged(received - self.keep)
                if not self.dated(incident, received)
                and not any(tables.record(cve) and not self.stale(cve, received) for cve in tables.cves_of(incident))]

    # The label and the estimate a machine can put on an Incident.

    def level(self, incident):
        """Puts on the Incident, by machine, the label "attacked" (the catalog lists one of its CVEs) and the urgent
        estimate (attacked, or somebody gives one of its CVEs a score of `urgent_score` or more). The estimate is
        only for how long its addresses are tracked; how an Incident ranks is judged where the model takes part, not
        here (its CVSS values Tables writes by machine: `rescore`). Called wherever a CVE, a score or a listing of the
        Incident changes: the ends of its Asked addresses are written again when the estimate changed."""
        tables, bar = self.tables, self.settings.number("urgent_score")
        cves = tables.cves_of(incident)
        attacked = any(tables.fact(cve, KEV) for cve in cves)
        kept = [one for cve in cves for one in (tables.record(cve), tables.fact(cve, NVD)) if one]
        urgent = attacked or any(score["score"] >= bar for one in kept for score in one.facts["scores"])
        before = tables.level(incident)
        tables.set_level(incident, attacked, urgent)
        if attacked != bool(before[0]):
            tables.mark(incident, "attacked")
        if urgent != bool(before[1]):
            for address in tables.wants_of(incident):
                self.ask(address)

    # CVEs and their records.

    def hold(self, incident, cve, received):
        """The Incident takes a CVE nobody holds: its record is asked for, and what is already known of it applies.
        False when that took the Incident away (a record too old)."""
        self.tables.hold(incident, cve)
        self.want(incident, readers.record_address(cve))
        kept = self.tables.record(cve)
        if kept and not self.apply(incident, kept.facts, received):
            return False
        if kept:
            self.joining.append(cve)  # a record kept while nobody held the CVE: what it cites joins it now
        # Asked for once even when a copy is kept: the record may have changed while nobody held the CVE.
        self.fetch_record(cve, None, None, received)
        if not kept:
            self.level(incident)
        return True

    def dated(self, incident, received):
        """Whether the Incident holds something with a new date of its own, whatever the age of its CVE: an official or
        vendor notice (`DATED`; no news item) or a listing as attacked, within keep_days. A notice with no date of its
        own counts from when the Incident was first seen."""
        tables = self.tables
        seen = tables.first_seen(incident)
        if any(self.kind(source, id) in DATED and received - (seen if date is None else date) <= self.keep
               for source, id, _, date, *_ in tables.items_of(incident)):
            return True
        return any(kept and received - kept.facts["added"] <= self.keep
                   for kept in (tables.fact(cve, KEV) for cve in tables.cves_of(incident)))

    def stale(self, cve, received):
        """Whether what is kept of the CVE's record says it is no news: published more than keep_days back, or not
        published at all. False while no record of it has arrived."""
        kept, listed = self.tables.record(cve), self.tables.fact(cve, KEV)
        if listed and received - listed.facts["added"] <= self.keep:
            return False  # listed as attacked within keep_days: news, whatever the age of the CVE
        facts = kept.facts if kept else {"state": "PUBLISHED", "published": received}
        return facts["state"] != "PUBLISHED" or facts["published"] is None or received - facts["published"] > self.keep

    def release(self, incident, cve, received):
        """The Incident lets go of a CVE whose record is no news. An Incident started as a CVE holds it: started as
        this one, it goes, and what it held is placed again at once, now without the CVE. Started as anything else,
        it stays."""
        tables = self.tables
        if tables.address(incident) != cve:
            tables.unhold(incident, cve, RECORD, readers.record_address(cve))
            tables.mark(incident, "cves")
            self.ask(readers.record_address(cve))
            self.level(incident)
            if self.written(incident):  # with no CVE left, `settle` takes it into the Incident its page names
                self.parted.append((incident, cve))
            return
        self.rebuild(incident, received, without=cve)

    def rebuild(self, incident, received, without=None):
        """The Incident is dropped and what it held placed again at once, as if it came now: its items, each as its
        Source (or the Summarizer's judgment) makes it, their points, pages and hashes; then each CVE it held beside
        (`without` aside) that no item took, an Incident of its own again."""
        tables = self.tables
        # What each item named in its entry, and a story's points: dropping forgets them. Its page is not taken into
        # its entry: the page comes back after the items, as when they came.
        items = [(source, id, title, date, text, address, self.entry_named(source, id, title, address, text))
                 for source, id, title, date, text, address in tables.items_of(incident) if source != RECORD]
        points = tables.points_of(incident)
        pages = {address: self.page_of(source, address) for source, *_, address, _ in items if self.page_of(source, address)}
        hashes = {(source, id): tables.item_hash(source, id) for source, id, *_ in items}
        others, origin = [other for other in tables.cves_of(incident) if other != without], tables.origin(incident)
        self.drop(incident, "placed again", received)
        for source, id, title, date, text, address, named in items:
            extract = readers.Extract(id, date, title, address, text, named)
            if not self.place(source, extract, received) and address in pages and self.tables.page(address) is None:
                # Its entry names only CVEs of long ago: the page read before may name news, so it is placed once
                # more with it. Still nothing: the page is forgotten again.
                hash, text_, landed, changed = pages[address]
                tables.keep_page(address, hash, text_, changed, landed)
                if not self.place(source, extract, received):
                    self.ask(address)
        for (source, id), count in points.items():
            tables.points([source], id, count)
        # Then their pages, as read (when it changed, where it landed), and the items at each placed again with it, as
        # `page` places them: a page's CVEs, links and landing count as a page's, never as the entry's.
        for address, (hash, text, landed, changed) in pages.items():
            if tables.wanting(address) and tables.page(address) is None:
                tables.keep_page(address, hash, text, changed, landed)
                self.place_at(address, received)
        for source, *_, address, _ in items:  # a page of another site linking to it, as a new item's (`entry`)
            if source in self.pieces:
                self.linked_to(address, received)
        for (source, id), hash in hashes.items():
            if hash is not None and tables.incidents_of_item(source, id):
                tables.keep_item(source, id, hash)
        # What it held beside (CVEs gathered into it) and no item took: each an Incident of its own again, from what
        # is kept of its record. Nothing else would name them again. With the date of the Incident they were in: an
        # Incident that is started again gets no new date.
        for other in others:
            if tables.incident_of_cve(other) is None:
                self.hold(tables.start(other, received, False, origin), other, received)

    def apply(self, incident, facts, received, before=()):
        """What a CVE's record says, on the Incident that holds the CVE. `before`: the scores the Incident knew of
        this record. False when the Incident lets go of the CVE."""
        tables, cve = self.tables, facts["cve"]
        # No news: nothing of it stays, unless the Incident holds something with a newer date of its own.
        if self.stale(cve, received) and not self.dated(incident, received):
            self.release(incident, cve, received)
            return False
        incident = self.under(incident, cve, received)
        tables.show(incident)  # it holds an item of the CVE list
        if product(facts):
            tables.set_product(cve, product(facts))
            self.named_so(product(facts))
        self.touched.add(tables.product_of(cve))
        tables.mention(incident, RECORD, readers.Extract(cve, facts["published"], facts["title"] or cve,
                                                         readers.CVE_PAGE + cve, facts["description"], (cve,)),
                       record=True)
        tables.mark(incident, "record")
        if facts["scores"] != list(before):
            tables.mark(incident, "score")  # the scores the record gives changed, whatever they are
        self.level(incident)
        return True

    def under(self, incident, cve, received):
        """The Incident a CVE's record belongs to. The news goes under the CVE's Incident: a story or an article (and a
        post of the mailing list or a repository: `WRITTEN`) may take a CVE nobody holds, and holds it only until that
        CVE's record is there. Then the CVE is an Incident of its own, started here; `settle` places the item and what
        came by the CVE again. Any other Incident keeps its CVE: one started as this CVE, a notice's, and one that
        held the CVE's record before (CVEs gathered into it)."""
        tables = self.tables
        held_before = tables.address(incident) == cve or tables.is_mention(incident, RECORD, cve)
        if held_before or not self.written(incident):
            return incident
        origin = tables.origin(incident)  # with the date of the Incident it was in, as a CVE that `release` starts again
        tables.unhold(incident, cve, RECORD, readers.record_address(cve))
        tables.mark(incident, "cves")
        self.level(incident)
        own = tables.start(cve, received, False, origin)
        tables.hold(own, cve)
        self.want(own, readers.record_address(cve))
        self.parted.append((incident, cve))
        return own

    def written(self, incident):
        """Whether the Incident is a story's or an article's (any kind of `WRITTEN`): its own items are of those
        kinds, all of them."""
        kinds = {self.kind(source, id) for source, id, *_, own in self.tables.mentions_of(incident) if own}
        return bool(kinds) and not kinds - set(WRITTEN)

    def kind(self, source, item):
        """What an item is to the Processor: its Source's kind, but a notice the Summarizer judged a discussion is a
        discussion from then on: it starts nothing on the Board, dates nothing (no notice, `DATED`), holds a CVE only
        until the CVE's record is there, as an article does (`WRITTEN`), and naming only CVEs of long ago it is
        dropped (no news item: `place`)."""
        kind = self.settings.sources.get(source, {}).get("kind")
        return "discussion" if kind == "notice" and self.tables.discussion(source, item) else kind

    def demoted(self, source, item, received):
        """The Summarizer judged a notice item a discussion: each Incident it is the own item of is placed again at
        once, now with the item as an article (the `release()` path). A CVE-less one that holds nothing else starts
        again off the Board; the CVEs the item gathered go as an article's do. An Incident it only joined keeps the
        Mention, and is shown only by what it holds beside."""
        for incident, own in self.tables.incidents_of_item(source, item):
            if not own:
                self.unshow(incident, received)
            elif self.tables.address(incident) is not None:  # not gone already with another of its items
                self.rebuild(incident, received)
        self.settle(received)

    def settle(self, received):
        """After a CVE left a story's or an article's Incident (for one of its own, or let go of as no news): every item of that Incident that
        names the CVE (in its entry or on its page) is placed again and is a Mention of the CVE's Incident. One that
        is not the Incident's own and names nothing it still holds is its Mention no more. The own items come last:
        when the Incident holds no CVE any more, placing them takes it into the first Incident its page names."""
        tables = self.tables
        self.join_cited(received)
        while self.parted:
            incident, cve = self.parted.pop(0)
            for source, id, title, date, text, address, own in tables.mentions_of(incident):
                page = self.keyed(source, address)
                entry, names = self.names(source, title, self.entry_named(source, id, title, address, text), page)
                if source == RECORD or cve not in names:
                    continue
                self.place(source, readers.Extract(id, date, title, address, text, entry), received)
                if not own and not set(names) & set(tables.cves_of(incident)):
                    tables.unmention(incident, source, id, address)
                    self.ask(address)

    def respell(self):
        """At a start, the Products of held CVEs are read again from their records: a store of before 2026-11-30
        kept them in another spelling, and two spellings of one Product would never meet. Those that changed are
        looked at for gathering with the next write. A CVE whose record names none keeps what it has."""
        # shortcut: every held record is read at every start; a mark of the spelling in the store when starts get slow
        changed = [(cve, new) for cve, kept, facts in self.tables.kept_products()
                   for new in [product(facts)] if new and new != kept]
        if changed:
            with self.tables.writing():
                for cve, new in changed:
                    self.tables.set_product(cve, new)
                    self.touched.add(new)
                for new in {new for _, new in changed}:  # once all are respelled: the names Summaries gave meet them
                    self.named_so(new)

    def named_so(self, named):
        """A record Product now held: the CVEs whose Summary named it before its record came (by its product name,
        or its vendor and product name together) are its CVEs, unless the name fits Products of two vendors. So
        that a Summary and a record meet in either order."""
        for name in {named.partition(":")[2], " ".join(named.replace(":", " ").split())}:
            if self.tables.has_product(name) and self.tables.record_products(name) == [named]:
                self.tables.respell(name, named)

    def summarized(self, incident, named):
        """The Summary's one product of an Incident: the Product of each of its CVEs whose record names none. In one
        folded spelling. A name equal to the product name of a record Product the store holds, or to its vendor and
        product name together, is that Product; one that fits Products of two vendors stays its own name (nothing is
        chosen), and a name inside another is no match."""
        named = folded(named)
        if not named:
            return
        found = self.tables.record_products(named)
        named = found[0] if len(found) == 1 else named
        for cve in self.tables.cves_of(incident):
            kept = self.tables.record(cve)
            if not (kept and product(kept.facts)):
                self.tables.set_product(cve, named)
                self.touched.add(named)

    def same(self, incident, address, received):
        """Its Summary says the Incident tells the same event as the one started as `address` (or the one that address
        went into): when the Incident holds no CVE, the two are one, as in gathering: the other's when it holds a CVE
        (the CVE's Incident always stays, whichever was seen first), else the one seen first keeps its address; the
        other goes into it and its address is recorded as moved, and the one that stays is marked for the Summarizer.
        Nothing when the other is gone or is the Incident itself (already one), when the Incident holds a CVE (a CVE's
        Incident is joined by its CVEs alone; the Summarizer lists it none), or when the other holds a CVE but was not
        started as one. Which Incidents a Summary may name is the Summarizer's to keep (those on the Board). Returns
        the decision, as the Processor's trail keeps it (`runner.same_event`): why ("accepted", "gone", "already one",
        "has a CVE"), and when accepted the addresses of the one that went and the one it went into."""
        tables = self.tables
        other = tables.incident_at(address) or tables.moved_to(address)
        if other is None or other == incident:
            return ("gone" if other is None else "already one"), None, None
        held = tables.cves_of(other)
        # Only one started as a CVE (its address one of its CVEs, as `release` tells it) is offered as one with a CVE
        # (the Summarizer's `offered`): one listed as CVE-less that took a CVE since is not joined so.
        if tables.cves_of(incident) or held and tables.address(other) not in held:
            return "has a CVE", None, None
        into, gone = (other, incident) if held else sorted((incident, other), key=lambda one: (tables.first_seen(one), one))
        went = tables.address(gone)
        tables.merge(gone, into, received)
        tables.mark(into, "merged")
        for wanted in tables.wants_of(into):  # what it wanted is tracked for the Incident it went into
            self.ask(wanted)
        return "accepted", went, tables.address(into)

    def gather(self, received):
        """함께 공개: several CVEs of one Product coming out at one time are one Incident. Of each Product whose CVEs
        changed since the last look: the Incidents that were started as a CVE and hold only that Product's CVEs, by
        their Published times. The earliest stretch of `gather_hours` that holds `gather_min_cves` CVEs or more in
        more than one Incident becomes one Incident, the earliest seen, whose address stays; and so on until no such
        stretch is left. What was gathered is not taken apart again. Returns how many Incidents went into another."""
        tables, gone = self.tables, 0
        span, least = self.settings.number("gather_hours") * 3600, self.settings.number("gather_min_cves")
        for named in sorted(one for one in self.touched if one):
            while True:
                groups = tables.groups(named)
                stretch = next((stretch for stretch in ([one for one in groups[first:]
                                                         if one.latest <= groups[first].earliest + span]
                                                        for first in range(len(groups)))
                                if len(stretch) > 1 and sum(one.cves for one in stretch) >= least), None)
                if stretch is None:
                    break
                into = min(stretch, key=lambda one: (one.first_seen, one.incident)).incident
                for incident, *_ in stretch:
                    if incident != into:
                        tables.merge(incident, into, received)
                        gone += 1
                tables.mark(into, "cves")
                self.level(into)
                for address in tables.wants_of(into):  # tracked for the Incident they went into
                    self.ask(address)
        self.touched.clear()
        return gone

    def named_new(self, cve, date, received, named=False):
        """A CVE the CVE list names as new (`named`: `date` is the naming's dateUpdated, and the record is asked for
        as named), or that NVD gives first: an Incident from now on, shown when its record has arrived."""
        if date is not None and received - date > self.keep:
            return OLD
        if self.tables.incident_of_cve(cve) is None:
            self.hold(self.tables.start(cve, received, False, received if date is None else date), cve, received)
            self.settle(received)  # what its kept record cites joins it
            result = STARTED
        else:
            result = REPEAT
        if named and self.tables.incident_of_cve(cve) is not None:  # not when what is kept took it away again
            self.fetch_record(cve, date, received, received)
        return result

    def named_updated(self, cve, date, received):
        """A CVE the CVE list names as updated: its record is asked for while an Incident holds it."""
        if self.tables.incident_of_cve(cve) is None:
            return UNHELD
        return self.fetch_record(cve, date, received, received)

    def record(self, facts, received):
        """A CVE's record as it arrived."""
        facts = dict(facts)
        updated = facts.pop("updated", None)  # beside the facts: it moves at every edit of the record
        whole = json.dumps(facts.pop("whole"), ensure_ascii=False)  # and the whole record, as received
        kept, started = self.tables.record(facts["cve"]), self.tables.started
        newest = self.tables.record_updated(facts["cve"])
        # up to a second, so a copy writing the same time without its fraction is not taken for older (no setting: the grain of the written time, not an operator's choice)
        if kept and updated is not None and newest is not None and updated < newest - 1:
            return OLDER  # a copy of before (a cache): what is kept is newer
        if kept and kept.hash == digest(facts):
            self.tables.record_updated(facts["cve"], updated)
            if self.tables.record_whole(facts["cve"]) != whole:
                # What a Summary reads of it changed outside the facts (what its references, affected entries and
                # problem types write beyond the typed links, version ranges and CWEs kept),
                # or the whole record of one kept before it was kept arrived: its Incident is marked.
                self.tables.record_whole(facts["cve"], whole)
                incident = self.tables.incident_of_cve(facts["cve"])
                if incident is not None:
                    self.tables.mark(incident, "record")
            return REPEAT
        self.tables.keep_record(facts["cve"], digest(facts), facts["published"], json.dumps(facts, ensure_ascii=False),
                                updated, whole, facts.get("links") or ())
        incident = self.tables.incident_of_cve(facts["cve"])
        if incident is None:
            return UNHELD
        if not self.apply(incident, facts, received, kept.facts["scores"] if kept else ()):
            self.settle(received)
            return OLD
        self.joining.append(facts["cve"])
        self.settle(received)
        return STARTED if self.tables.started > started else UPDATED if kept else JOINED

    def join_cited(self, received):
        """The CVEs whose record came, or whose kept record a new Incident took: the items their records cite join."""
        while self.joining:
            cve = self.joining.pop(0)
            kept = self.tables.record(cve)
            if kept:
                self.cited(cve, kept.facts.get("links") or (), received)

    def cited(self, cve, links, received):
        """A held CVE's record came: the notices and articles at the addresses it cites (or whose pages landed there)
        are placed again, and so join the CVE's Incident. Only an item's own keys are joined on: two records citing
        one address that no item has join nothing by it."""
        tables = self.tables
        for key in dict.fromkeys(map(url_key, links)):
            for source, id, title, date, text, address in tables.items_keyed(key):
                if (key in self.keys(source, address) and tables.incident_of_cve(cve) is not None
                        and tables.incident_of_cve(cve) not in {one for one, _ in tables.incidents_of_item(source, id)}):
                    named = self.entry_named(source, id, title, address, text)
                    self.place(source, readers.Extract(id, date, title, address, text, named), received)

    def keys(self, source, address):
        """An item's address by `url_key`, and where its page landed, unless another page landed there too. The page
        is the one the item is placed by (`keyed`): an entry that is the whole of what its address says has none."""
        page = self.keyed(source, address)
        key = landing_key(page["landed"]) if page else None
        return [url_key(address)] + ([key] if key and self.tables.landed_alone(key) else [])

    def names(self, source, title, entry, page):
        """The CVEs an item names: (those of its entry, those and its page's). A Source whose settings say
        cves_from = "title" names only those of its titles, in its entry and on its page alike."""
        if self.settings.sources.get(source, {}).get("cves_from") == "title":
            return readers.cves(title), readers.cves(title)
        return entry, tuple(dict.fromkeys(entry + (readers.cves(page["text"]) if page else ())))

    # Facts about a CVE that are no Mention.

    def listed(self, facts, received):
        """A row of the catalog of attacked CVEs. The row is kept whether or not the CVE is held, so that an Incident
        that takes hold of the CVE later is marked. Listed within keep_days, the listing is itself news: the CVE's
        Incident is on the Board at once, and one is started when nobody holds the CVE. Listed longer ago, it starts
        and shows nothing."""
        tables, cve, new = self.tables, facts["cve"], digest(facts)
        kept = tables.fact(cve, KEV)
        changed = not kept or kept.hash != new
        if changed:
            tables.keep_fact(cve, KEV, new, json.dumps(facts, ensure_ascii=False))
        fresh = received - facts["added"] <= self.keep
        incident = tables.incident_of_cve(cve)
        if incident is None:
            if not fresh:
                return OLD
            if self.before(facts["added"]):
                return BEFORE  # kept as a fact: it still labels a CVE an Incident takes later
            # The row is written already: what is kept of an old record does not take the new Incident away.
            self.hold(tables.start(cve, received, True, facts["added"]), cve, received)
            self.settle(received)  # what its kept record cites joins it
            return STARTED
        if fresh and not self.before(facts["added"]):
            tables.show(incident)  # also one that was waiting for its record
        if changed:
            self.level(incident)
        return UPDATED if changed else REPEAT

    def opened(self, was, received):
        """The cut moved back from `was` to where it is now. What the catalog or NVD said of a CVE nobody holds, kept
        as a fact because its day was before the cut, is worked as if its row came now, when its day is open now:
        NVD gives a row in the answer of the day it last changed, so one published on an earlier day came while that
        day was still before the cut and comes no second time; and the catalog may answer "not changed" for days.
        Returns how many Incidents that started."""
        started = 0
        for source, work, dated in ((KEV, self.listed, "added"), (NVD, self.scored, "published")):
            for facts in self.tables.unheld(source):
                if facts[dated] is not None and self.start <= facts[dated] < was:
                    if source == KEV:  # the catalog writes a day alone, which the kept JSON holds as a number
                        facts["added"] = readers.Day(facts["added"])
                    started += work(facts, received) == STARTED
        return started

    def scored(self, facts, received):
        """A row of NVD's answer. For a held CVE its scores are kept; a CVE nobody holds follows the CVE list's rule
        by the date NVD gives (an Incident from now on, shown when its record has arrived), and one published more
        than keep_days back or rejected is nothing."""
        tables, cve, started = self.tables, facts["cve"], False
        if tables.incident_of_cve(cve) is None:
            if facts["state"] == "Rejected":
                return REJECTED
            if facts["published"] is not None and received - facts["published"] > self.keep:
                return OLD  # of long ago, whatever the start
            if self.before(facts["published"]):
                # Kept as a fact, as the catalog's rows are: an Incident that takes the CVE later has its scores. Only
                # in the first keep_days after a start (a row older than keep_days is old above).
                tables.keep_fact(cve, NVD, digest(facts), json.dumps(facts, ensure_ascii=False))
                return BEFORE
            if self.named_new(cve, facts["published"], received) == OLD or tables.incident_of_cve(cve) is None:
                return OLD  # the second: what is kept of its record took the Incident away again
            started = True
        kept, new = tables.fact(cve, NVD), digest(facts)
        if kept and kept.hash == new:
            return STARTED if started else REPEAT
        tables.keep_fact(cve, NVD, new, json.dumps(facts, ensure_ascii=False))
        if facts["scores"] != (kept.facts["scores"] if kept else []):
            tables.mark(tables.incident_of_cve(cve), "score")
        self.level(tables.incident_of_cve(cve))
        return STARTED if started else UPDATED

    # Items.

    def place(self, source, extract, received):
        """Makes the item a Mention of every Incident its keys lead to: the CVEs it names in its entry and on its
        page, and its address. The CVEs nobody holds go to its own Incident, started when it has none; a CVE-less own
        Incident whose keys lead elsewhere goes into the first of those and leaves its address as moved. An entry of
        a notice Source puts its Incidents on the Board. A round-up gathers nothing: each CVE nobody holds is an
        Incident of its own. False, and nothing is stored: the item is dated further back than keep_days and joins
        nothing (`of_long_ago`); or it leads nowhere and names only CVEs it may not take, those whose record is no news
        (a notice takes them, a news item is an Incident of its own holding none of them); or it is a repository and
        nobody holds a CVE it names, of any age (a repository only joins)."""
        tables = self.tables
        kind = self.kind(source, extract.id)
        shown, apart = kind == "notice", kind == "round-up"
        page = self.keyed(source, extract.link)  # read already, for another item or before the entry changed
        entry, cves = self.names(source, extract.title, extract.cves, page)
        extract, cves = extract._replace(cves=entry), list(cves)
        # The addresses it links to (in its entry and on its page) that are a notice's or an article's held there, on
        # another site: a site's links to its own pages (the one before, the next, related ones) lead about the site.
        linked = [incident for url in dict.fromkeys(url.rstrip(".,;") for url in
                                                    extract.links + tuple(LINK.findall(extract.text + "\n" + (page["text"] if page else ""))))
                  if host_of(url) != host_of(extract.link) for incident in tables.incidents_at_item(url, self.pieces)]
        # A notice or an article at an address a held CVE's record cites (or whose page landed there) is a Mention of
        # the CVE's Incident; the CVE is not the item's (it starts nothing and is not kept as named).
        keyed = self.keys(source, extract.link) if source in self.pieces else []
        cited = [tables.incident_of_cve(cve) for key in keyed for cve in tables.citing(key)]
        self.unjoin(source, extract, page, cves, linked + cited)
        if extract.date is not None and received - extract.date > self.keep:
            return self.of_long_ago(source, extract, cves)
        held = tables.incidents_of_item(source, extract.id)
        own = next((incident for incident, is_own in held if is_own), None) or tables.incident_at(extract.link)
        found = ([incident for incident in map(tables.incident_of_cve, cves) if incident is not None]
                 + tables.incidents_mentioning(extract.link) + [incident for incident, _ in held]
                 + [incident for incident in cited if incident is not None])
        there = list(dict.fromkeys(found + linked))
        self.linked += bool(set(linked) - set(found))  # a link led where nothing else did
        # A CVE whose record is known to be no news is followed only by an official or vendor notice, which has a
        # date of its own (`DATED`). A repository takes no CVE nobody holds, of any age: it only joins what is there.
        unheld = [cve for cve in cves if tables.incident_of_cve(cve) is None and kind != "repositories"
                  and (kind in DATED or not self.stale(cve, received))]
        # Naming only such CVEs and leading nowhere, an item is dropped; but a news item is an Incident of its own,
        # by its address and holding none of them, as an article naming no CVE is: the Summarizer judges it. A
        # repository naming no CVE leads nowhere either (it reaches here only so, `repository` keeps it out).
        if (cves or kind == "repositories") and not unheld and not there and own is None and kind != "news":
            return False
        tables.key_item(keyed, source, extract.id)
        started, origin = {}, received if extract.date is None else extract.date  # what it starts has its date
        if apart:
            started = {cve: tables.start(cve, received, False, origin) for cve in unheld}
            there, unheld = there + list(started.values()), []
        if own is None and (unheld or not there):
            own = tables.start(unheld[0] if unheld else extract.link, received, shown, origin)
        elif unheld:
            tables.mark(own, "cves")  # one that was there takes CVEs
        for incident in dict.fromkeys(([own] if own is not None else []) + there):
            tables.mention(incident, source, extract, own=incident == own)
            if kind != "repositories":  # no page of a repository is read
                self.want(incident, extract.link)  # the item's page
            if shown:
                tables.show(incident)  # also one that was waiting for its record
        for cve in unheld:
            self.hold(own, cve, received)
        for cve, incident in started.items():
            self.hold(incident, cve, received)
        self.settle(received)  # a CVE whose record was kept already left a story's Incident as it was taken
        others = [incident for incident in there if incident != own]
        if own is not None and tables.address(own) is not None and not apart and others and not tables.cves_of(own):
            tables.merge(own, others[0], received)
            tables.mark(others[0], "merged")  # as every merge: the Summary of the one it went into is due again
            for address in tables.wants_of(others[0]):  # what it wanted is tracked for the Incident it went into
                self.ask(address)
        return True

    def unjoin(self, source, extract, page, cves, led):
        """The Incidents the item only joined (not its own) and that nothing of it leads to now are its Mentions no more:
        no CVE it names now, no record citing it, no link of it (`led`), no other item at its address. An oss-security
        post read once while its page carried other threads stayed in six Incidents after the page came back as the
        post alone; a notice that drops a CVE it named by mistake is the same. Only by what is read: an item whose
        page is not kept (not come yet, or a repository's) says nothing of its page's CVEs. An Incident the item's
        address went into by a merge (`moved`) keeps it: the Summary judged it the same event, and its keys never led
        there. An Incident it leaves stays, though the item alone made it (the post's 11-10 CVE-2026-109473): one
        wrong read would drop it, and the next right one start it again, its Summary lost."""
        tables = self.tables
        if page is None and self.settings.sources.get(source, {}).get("reader") not in readers.WHOLE:
            return
        led = set(led) | {tables.incident_of_cve(cve) for cve in cves} | {tables.moved_to(extract.link)}
        led |= set(tables.incidents_mentioning(extract.link, but=(source, extract.id)))
        for incident, own in tables.incidents_of_item(source, extract.id):
            if not own and incident not in led:
                tables.unmention(incident, source, extract.id, extract.link)
                self.ask(extract.link)

    def of_long_ago(self, source, extract, cves):
        """An item dated further back than keep_days is no news of its own: it starts nothing, takes no CVE, shows
        nothing and dates nothing. It reaches here as a notice its feed lists as revised now while its page states
        when it was published (`entry`, `page`), or placed again from what is kept. It is a Mention of each Incident
        that holds a CVE it names: the vendor's word on a CVE that is news, material as the record of a CVE of long
        ago is. Not of an Incident whose Published time its date would move, one within keep_days before the item that
        started the Incident: an Incident is dropped by that time. And not of one that has no Mention and is not
        shown: a CVE held with nothing said of it yet (what is left of the Incident the notice itself started by its
        feed's date, waiting for its record) is no news to join. False: no such Incident, and nothing is stored."""
        tables = self.tables
        there = [incident for incident in dict.fromkeys(map(tables.incident_of_cve, cves))
                 if incident is not None and extract.date < tables.origin(incident) - self.keep
                 and (tables.shown(incident) or tables.items_of(incident))]
        for incident in there:
            tables.mention(incident, source, extract)
            self.want(incident, extract.link)  # its page, while it is a Mention
        return bool(there)

    def entry(self, source, extract, received):
        """An entry of a feed. Returns which of the four it was. One dated after it came is dated when it came, and told
        apart from the last by what it says (its own date as written): unchanged, it stays a repeat. One dated by a
        day alone is dated at that day and kept as a day alone: no time is put in its place, neither a midnight nor
        the time it was first seen (the site draws the day with no time), so what is shown does not depend on when the
        feed was read. So is one a feed that writes a day with no time wrote at 00:00:00. One with no date is not
        taken: nothing of it is stored, and the time it came is never put in a date's place. Where its page is where
        its day is (`states`), the page is asked for as a page nobody holds yet, and the entry is taken at a later
        read of its feed, once the page has stated the day (`AWAITS`: the runner opens the feed again though its body
        is the same); a page that never states one leaves it untaken (`awaited`). Anywhere else, and where its page's
        host has a documented limit (never asked for by the Processor), its date is found nowhere (`UNDATED`). A list
        that states a month and no day bounds its entries' age by it (`readers.NoLater`): one whose month ended more
        than keep_days ago is old with no page asked. One dated by its page alone is as old as its page says: no
        feed's date stands beside it that would make it an old notice revised now."""
        said = digest(extract)
        if isinstance(extract.date, readers.NoLater):
            refused = self.gate(extract.date, received)
            if refused:
                return refused
            extract = extract._replace(date=None)
        # A feed that writes a day with no time (its Source's entry says so, `date_only`): an entry it writes at
        # 00:00:00 is a day alone, the day its own zone's calendar says.
        if isinstance(extract.date, readers.Midnight) and self.settings.sources.get(source, {}).get("date_only"):
            extract = extract._replace(date=readers.Day(extract.date.day))
        # Dated by its page, when the page is kept and states its time (or its day).
        fed = self.came(extract.date, received)
        extract = extract._replace(date=self.came(self.by_page(source, extract.date, extract.link), received))
        if extract.date is None:
            # A page on a host with a documented limit is never asked for by the Processor (`limited`): its day
            # cannot be had there, and the entry's date is found nowhere.
            if not self.states(source, extract.link) or self.limited(extract.link):
                return UNDATED
            return self.awaited(extract.link, received)
        refused = self.gate(extract.date, received)
        # Too old by its page while its feed's date passes: an old notice revised now. It starts nothing, and may
        # still be the Mention of an Incident that holds a CVE it names (`of_long_ago`). With no date of its feed
        # there is no such word of the feed's: it is old.
        if refused and not (refused == OLD and fed is not None and self.gate(fed, received) is None):
            return refused
        kept, before = self.tables.item_hash(source, extract.id), self.tables.started
        if kept == said:
            return REPEAT
        if not self.place(source, extract, received):
            # Taken by its date, a repository goes only because nobody holds a CVE it names (`place`), of any age.
            return UNHELD if not refused and self.kind(source, extract.id) == "repositories" else OLD
        # An entry that is the whole of what its address says (a forum's post): its text is the page of its address,
        # written once an Incident wants it. Its CVEs are its entry's already: nothing is placed by it (`keyed`).
        if self.settings.sources.get(source, {}).get("reader") in readers.WHOLE:
            self.whole(extract.link, extract.text, received)
        self.tables.keep_item(source, extract.id, said)
        if kept is None and source in self.pieces:
            self.linked_to(extract.link, received)
        return STARTED if self.tables.started > before else UPDATED if kept else JOINED

    def whole(self, address, text, received):
        """An entry's own text kept as the page of its address, never asked for: what a Summary reads of a Mention is
        its page, and a post's address would answer its thread's whole page. Written when its text changes, as a page
        is: a post whose title alone changed leaves it as it stands. It lives as its Incident's want does (`ask`)."""
        new = hashlib.sha256(text.encode("utf-8")).digest()
        kept = self.tables.page(address)
        if not kept or kept["hash"] != new:
            self.tables.keep_page(address, new, text, received)

    def awaited(self, address, received):
        """An entry with no date whose own page is where its day is, and has not stated it. Never asked: asked for as
        a page nobody holds yet. It had its answer (a page, a refusal, a request that failed) and the day is still
        not stated: asked again only once that answer is `page_wait_seconds` old at this read of its list (`received`:
        counted between the two answers as the Fetcher saw them, so a Processor that works a backlog does not take
        every answer of it for a day old), never at every read of its list
        (the Fetcher forgets an address's refusals when it is asked no more, so a host that refuses would be asked
        every interval and never rested). Asked, its next answer is opened though its bytes are the ones worked
        last (`reopen`): what changed may be its host's pattern, or the page was kept before its host had one.
        A page that came and states no day leaves the entry's date found nowhere (`UNDATED`: counted, and its
        Source's row runs to its alert); one still to come, or that did not come, is waited for (`AWAITS`)."""
        tables = self.tables
        answered = tables.named_answer(address)
        if answered is None or answered[0] <= received - self.settings.number("page_wait_seconds"):
            if answered and not answered[1]:
                tables.unname(address)  # as `name`: an answer with no text goes when the page is asked for anew
            tables.reopen(address)
            tables.wait(address, self.now)
            self.ask(address)
        return UNDATED if answered and answered[1] else AWAITS

    def linked_to(self, address, received):
        """A notice or an article that came after a page of another site that links to it: that page's items are
        placed again, so that they join it now."""
        for page in self.tables.pages_linking(address):
            if host_of(page) != host_of(address):
                self.place_at(page, received)

    def place_at(self, address, received):
        """The items whose address this is (a record's aside) are placed again, each with what its entry named."""
        for source, id, title, date, body in self.tables.items_at(address):
            if source != RECORD:
                named = self.entry_named(source, id, title, address, body)
                self.place(source, readers.Extract(id, date, title, address, body, named), received)

    def entry_named(self, source, id, title, address, text):
        """The CVEs an item's entry names: those kept with its Mention (`named_by`), then those of its title, address
        and text, each once."""
        return tuple(dict.fromkeys(self.tables.named_by(source, id) + readers.cves(title, address, text)))

    def story(self, source, extract, points, received):
        """A story is taken by amount, not by what it means: when it names a CVE, when its link is an article of a
        news Source or an address an Incident has, or when its title or link has a word of the hand-kept list. One
        that is taken is worked like any entry; of any other nothing is kept, and it is looked at again whenever it
        is collected again."""
        tables, link = self.tables, extract.link
        if not (extract.cves or host_of(link) in self.news or tables.incident_at(link) is not None
                or tables.incidents_mentioning(link) or tables.wanting(link)
                or (self.words and self.words.search(extract.title + "\n" + link))):
            return UNTAKEN
        result = self.entry(source, extract, received)
        if result not in (OLD, BEFORE, UNDATED, AWAITS) and points is not None:
            tables.points([source], extract.id, points)  # as the story's own answer gives them
        return result

    def repository(self, source, extract, received):
        """A repository is taken only when it names a CVE id: then it is worked like any entry, joining that CVE's
        Incident or starting it. Of any other nothing is kept."""
        return self.entry(source, extract, received) if extract.cves else UNTAKEN

    def points(self, id, points):
        """A story's points as the Source of points gives them: a fact about a story that is held. It starts nothing."""
        changed = self.tables.points(self.stories, id, points)
        return UNHELD if changed is None else POINTS if changed else REPEAT

    def stated(self, address, raw):
        """The time a page states it was published, as the page writes it, or None: found in the page as received
        (`raw`) by the pattern its host's entry gives (`page_published`). A host with the pattern whose page states
        none, or none that is a time or a day (`readers.stated`), is counted for the log (`page_undated`)."""
        pattern = self.settings.page_published(host_of(address))
        if pattern is None or raw is None:
            return None
        found = pattern.search(raw)
        # The pattern's group is the page as received: markup inside it (a table's cell, a span that breaks the
        # words) is no part of the time, and what is kept is its words.
        words = readers.plain(found.group(1) or "") if found else ""  # a group that took no part: no words
        if words and readers.stated(words) is not None:
            return words
        self.undated += 1
        return None

    def page(self, address, text, received, landed=None, raw=None):
        """A page as it arrived, for every item whose page it is: the CVEs it names are that item's keys too, and so
        is where it landed (`landed`: the address that answered, when the asking was led elsewhere). `raw`: the page
        as received, given for a host whose pages state the time they were published (`stated`). An answer of an
        address whose host has no page of its own (asked before the host's entry said so) is its thread's whole page:
        not kept, said in the log ("no_page"); its asking ended at the start (`unask_hosts`)."""
        tables = self.tables
        if self.limited(address) == "no_page":
            return "no_page"
        # What changes at every read with no news in it is taken out first: the hash, the keys and the kept text
        # are all of the stripped page.
        text = stripped(text, self.settings.page_strip(host_of(address)))
        kept, before = tables.page(address), tables.started
        new = hashlib.sha256(text.encode("utf-8")).digest()
        same = bool(kept) and kept["hash"] == new
        # The time it states is written whenever the page is opened, also when its text is the one kept (the time
        # is in the markup the text is made without). One it stated before stays when it states none now.
        stated = self.stated(address, raw)
        restated = stated is not None and stated != (tables.published(address) if kept else None)
        if same and restated:
            tables.state(address, stated)
        if same and kept["landed"] == landed and not restated:
            return REPEAT
        # Only where it landed changed: written, and the items are placed again for the join; the page is no news.
        if same:
            tables.land(address, landed)
        else:
            tables.keep_page(address, new, text, received, landed, stated)
        if not tables.wanting(address):
            return REPEAT if same else NAMED  # kept for the Summarizer only: no item's page, and no Incident's
        out = None
        for source, id, title, date, body in tables.items_at(address):
            if source != RECORD:
                # Its own date as this page says it, where the page's host names that. A date the page changed
                # passes what an entry's date passes, or the item was taken by its feed's date alone and goes. A
                # page that states a day alone: the item is dated at that day, a day alone.
                # What its entry named, before it may go: gone, its Mentions keep nothing of it.
                named = self.entry_named(source, id, title, address, body)
                paged = self.came(self.by_page(source, date, address), received)
                if paged != date:
                    out = self.gate(paged, received)
                    if out:
                        # Too old, it is placed once more: it may still join (`of_long_ago`), and then its page stays.
                        self.retire(source, id, address, received, ask=out != OLD)
                        if out == OLD:
                            if tables.page(address) is None:  # it went with the Incident the item started
                                tables.keep_page(address, new, text, received, landed, stated)
                            self.place(source, readers.Extract(id, paged, title, address, body, named), received)
                            self.ask(address)
                        continue
                self.place(source, readers.Extract(id, paged, title, address, body, named), received)
        if out and not tables.wanting(address):
            return out  # the page's own item went and nobody else wants the page
        if same:
            return REPEAT
        for incident in tables.wanting(address):
            tables.mark(incident, "page")
        return STARTED if tables.started > before else UPDATED if kept else JOINED
