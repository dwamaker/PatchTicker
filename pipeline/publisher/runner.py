"""The Publisher's loop: takes the Summarizer's documents that changed since its place and writes what the site reads of
them: each Incident's page, and the Board's files (the months, the index, the week, the status)."""

import datetime
import decimal
import json
import os
import re
import sqlite3
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from pipeline import document, reading, records, request, watch
from pipeline.handkept import listed, lists
from pipeline.products import Known
from pipeline.publisher import card, check, feeds, kept, pages, products, rows
from pipeline.publisher.tables import Tables, encode
from pipeline.settings import DAY, Settings, SettingsError
from pipeline.store import MARKS, PUBLISHER, SUMMARIZER, Store, stamp
from pipeline.trail import Trail

# A month's file, apart from the Board's other files: the name the site asks for (`web/app.mjs` `board/${m}.json`).
MONTH = re.compile(r"board/\d{4}-\d{2}\.json")
# The day files' folder: `<DAYS><YYYY-MM-DD>.json` and `.search.json`, the names the site asks for; not a setting.
DAYS = "board/days/"
# The five kinds of the Board's files the delete guard counts by their files on the target, each with the prefix of
# its files, `<prefix><name>.json` (the months: the `board/` files `MONTH` names). Their order is the order their
# deletes go in (`delete_files`).
KINDS = {"months": "board/", "check": "check/p/", "lists": "lists/d/", "sitemaps": "sitemaps/", "cve_map": "cve_map/"}
# Every kind of file named `<prefix><name>.json` (`file_path`, `file_name`): the five, the pages and their EPSS files.
PREFIXES = KINDS | {"pages": "pages/", "epss": "epss/"}
# A page's link-preview card in a language: with its EPSS file, a file of the page's that goes with it (`unscore`), of
# no kind of its own.
CARD = re.compile(r"og/[a-z]{2}/(.+)\.png")
# The delete guard's kinds (revisions 1 and 3) the keep record feeds, and the pages whose rows it holds: withheld with it.
# The kinds' names are the code's own, of no file a reader sets: not a setting.
FED = {"pages", "lists", "sitemaps", "cve_map"}
# IndexNow: the endpoint the engines that take it share, and the key's variable (public by design: the engines read it
# at <site>/<key>.txt). The most addresses one request holds: the setting `indexnow_urls`.
INDEXNOW = "https://api.indexnow.org/indexnow"
INDEXNOW_KEY = "FETCHER_INDEXNOW_KEY"
# Not settings: the endpoint is IndexNow's own address, the variable's name is the code's, and a key's form (below)
# is the one IndexNow takes.
KEY = re.compile(r"[a-f0-9]{32}", re.ASCII)


@dataclass
class Sweep:
    """One whole pass of the Board's files (`Publisher.board`): what its steps make, by name, for the steps after it.
    Each field is set once, by the step named above it, and never set again; one not set yet is no attribute."""
    now: float
    sizes: dict  # each kind's size as the delete guard counts it, before a page is written (`Publisher.sizes`)
    since_board: str  # the start of `page_days`, in the site's time
    # `served`: the documents the Board's files are made of
    mapped: list = field(init=False)
    # `pages_written`
    page_index: list = field(init=False)
    first_seen: dict = field(init=False)  # each indexed page's first seen
    on_target: set = field(init=False)  # the pages the target holds a file of
    seeded: set = field(init=False)
    written: set = field(init=False)  # of those, the pages that are no move
    current: set = field(init=False)  # of those, the Pipeline's whose file on record is this pass's document
    current_ids: set = field(init=False)  # the ids of those documents (two addresses may share a slug)
    # `pages_going`
    doomed: list = field(init=False)  # the pages to delete
    moves: list = field(init=False)  # the moves to write
    leave: bool = field(init=False)
    on_file: list = field(init=False)  # the pages to delete that have a file
    before: set = field(init=False)  # the deletes refused before this pass
    pages_out: bool = field(init=False)  # the guard withholds the pages' deletes
    going: set = field(init=False)
    shows: set = field(init=False)
    # `with_seed`
    carried: list = field(init=False)  # the seed's Incidents still on the Board's files
    slugs: dict = field(init=False)  # every seed Incident within `page_days`, by slug
    retired: set = field(init=False)
    off: set = field(init=False)  # the seed's off the Board's files by their CVEs
    held: list = field(init=False)  # the documents the Board holds, oldest first
    months: dict = field(init=False)
    dated: dict = field(init=False)  # the same by their day of first sight (UTC), for board/days/ (`days` is taken)
    day_files: dict = field(init=False)  # `board`: {path: value} of board/days/ (`Publisher.day_files`)
    # `board`: the check documents and their index
    docs: dict = field(init=False)
    index: dict = field(init=False)
    # `keep_record`
    shown: list = field(init=False)
    fresh: list = field(init=False)
    since_keep: str = field(init=False)  # the start of `page_keep_days`
    doomed_rows: set = field(init=False)
    dropped: set = field(init=False)
    held_rows: list = field(init=False)
    # `board`: what the keep record feeds
    sitemap: dict = field(init=False)
    days: dict = field(init=False)
    list_index: dict = field(init=False)
    maps: dict = field(init=False)
    shards: dict = field(init=False)
    # `epss_files`: the EPSS files, and board/epss-rises.json
    scores: dict = field(init=False)
    rises: dict = field(init=False)
    # `board`: each kind's files no longer made
    gone: dict = field(init=False)
    # `guard`: the kinds whose deletes it withholds, what leaves a withheld kind's files as last written, and the
    # record's word for each file written (`Tables.put`)
    out: set = field(init=False)
    unheld: object = field(init=False)
    fed: object = field(init=False)


class Publisher:
    def __init__(self, settings, store, target, clock, trail, vendors=None, news_hosts=(), cnas=None, well_known=None,
                 indexnow=None, unreadable=()):
        self.settings, self.store, self.target, self.clock, self.trail = settings, store, target, clock, trail
        self.indexnow = indexnow  # (key, post) while switched on, else None
        self.tables = Tables(store, settings.numbers)
        # What the Processor's material is read with for an Incident with no document yet, as the Summarizer reads it.
        self.kinds = {name: source["kind"] for name, source in settings.sources.items()}
        self.vendors, self.news_hosts, self.cnas = vendors or {}, news_hosts, cnas or records.NO_CNAS
        self.unreadable = unreadable  # the hosts whose pages are never read, the Summarizer's list
        # The known vendors' file as it is at the start, read with the other lists: the site's copy is this.
        self.vendor_file = settings.vendors.read_bytes() if settings.vendors else None
        self.indexes = {name: source["address"] for name, source in settings.sources.items()
                        if source["reader"] == "nuclei"}  # the Nuclei templates' index
        # FIRST's EPSS file's Source. shortcut: the first that reads it (the shipped settings name one); give each its
        # own files if a second is added.
        self.epss = next((name for name, source in settings.sources.items() if source["reader"] == "epss"), None)
        # The well-known products (kind: label: {ids, names}) as the check documents read them: a label and its names.
        self.well_known = well_known or {}
        self.known = Known(self.well_known, products.led_by(self.vendors))
        self.passed = set()  # the Incidents passed over as unreadable, each said once
        self.said = self.began = None  # when it last said it was alive; when it first did, since this start
        # The Board's files: due at a start and when the Summarizer's pause flips; `state` what the status said last
        # (None: not written since the start), `swept` when it was last written whole.
        self.due, self.state, self.swept = True, None, None
        self.came = None  # whether a Summary was coming (`coming`) when the Board's files were last written
        # The delete guard's clock: "back" or "jump" while the clock is held wrong (None: right); a jump kept in the
        # store is held from the start, without a second alert.
        self.held = "jump" if self.tables.jumped() is not None else None
        # The kinds the last whole pass withheld by themselves (more than half of a kind): said once each time.
        self.withheld = set()

    def close(self):
        self.store.close()

    def alive(self, now):
        """Says it is alive when that is due, as the other parts do. Never inside a transaction."""
        if self.said is None or now < self.said or now - self.said >= self.settings.number("alive_every_seconds"):
            self.store.alive(PUBLISHER, now)
            self.began = now if self.began is None else self.began
            self.said = now
            watch.others(PUBLISHER, self.store, self.settings, self.trail, now, self.began)  # the three others
        return now

    def work(self):
        """One step: the documents that changed since their place, then the Incidents the Processor marked for the
        Publisher since theirs, each mapped onto its positions, each place moved past them, while the step may still
        spend time on its documents (`spare`: the next goes on from the place); then the Board's files when due: at a
        start, every `sweep_minutes` (the site's "refreshed every 10 minutes", `web/llms.txt`: every new `updated`
        sends each open tab for the week again), and when the Summarizer's pause flips. A change waits for them. False
        when nothing was taken."""
        now = self.clock()
        if self.wrong_clock(now):
            return False
        self.alive(now)
        # The Summarizer's budget going out or back moves the status at once, not at the next sweep.
        self.due |= self.state is not None and self.tables.paused() != ("summaries" in self.state)
        self.due |= self.state is not None and self.coming() != self.came  # so does a Summary coming or not
        sweeping = self.due or now - self.swept >= self.settings.number("sweep_minutes") * 60
        sizes = self.sizes(now) if sweeping else None  # before a page is written: the delete guard counts what was
        wrote, deleted = [], []
        self.spent, self.left = 0, False  # the seconds this pass spent writing documents; whether it left some
        try:
            taken = self.tables.documents_after(self.tables.place())
            # The newest first seen first, so a pass that leaves documents (`spare`) leaves the oldest, not the rows
            # the Board draws first; the place moves only past an unbroken run of those taken in order, so it still
            # means "every document up to here is written" (one written ahead of it is taken again by the next pass, a
            # hash and no write).
            done, at = set(), 0
            for n, address, made in sorted(taken, key=lambda one: one[2]["first_seen"], reverse=True):
                if not self.spare():
                    break
                wrote += self.page(address, made, now, False)
                done.add(n)
                while at < len(taken) and taken[at][0] in done:
                    self.tables.move_place(taken[at][0])
                    at += 1
            marked = self.tables.marks_after(self.tables.place(MARKS))
            for n, address in marked:
                if not self.spare():
                    break
                if made := self.tables.document(address):
                    wrote += self.page(address, made, now, False)
                self.tables.move_place(n, MARKS)
            if sweeping:
                # A page over one the seed carried is written in a whole pass only, so the page and the carried row
                # change hands together: the queue's place has moved past it, so it is found here, in the Board's one
                # read of its documents (`board`), the only writer there, paged or not.
                read_rows = self.tables.board_rows()
                seeded = self.tables.seeded_pages() | self.tables.carried_slugs()
                for address, made in read_rows:
                    if made is not None and pages.slug(made["id"]) in seeded:
                        if not self.spare():
                            break
                        wrote += self.page(address, made, now)
                self.board(now, wrote, deleted, sizes, read_rows)
        finally:  # what a pass wrote before a refusal is logged too: its hashes are kept, so it is never written again
            if wrote or deleted:  # with the pass's seconds: the longest pass of a run is read from the log
                self.trail.write({"at": stamp(now), "seconds": round(self.clock() - now, 3), "wrote": wrote}
                                 | ({"deleted": deleted} if deleted else {})
                                 | ({"left": True} if self.left else {}))  # documents wait for the next pass
        return bool(taken or marked)

    def wrong_clock(self, now):
        """The delete guard's clock check, first in every pass: a clock before the last whole pass ("back", until it
        passes it), or more than `delete_jump_hours` after it, holds every write: a wrong clock makes every file
        wrong. One alert when it begins, dated at the last whole pass (a wrong `now` would name a log file the next
        right write prunes), one when it ends, which also makes the next pass whole."""
        last = self.tables.swept()
        held = None
        if self.tables.jumped() is not None:
            held = "jump"
        elif last is not None and now < last:
            held = "back"
        elif last is not None and now - last > self.settings.number("delete_jump_hours") * 3600:
            self.tables.keep_jump(now)
            held = "jump"
        if held != self.held:
            if held == "back":
                self.trail.alert(last, f"the clock went back: {stamp(now)}, the last whole pass {stamp(last)}; nothing "
                                      "is written until it passes that or the owner runs "
                                      "`python -m pipeline.publisher.accept clock <settings>`")
            elif held == "jump":
                self.trail.alert(last, f"the clock jumped forward: {stamp(now)}, the last whole pass "
                                 f"{stamp(last)}; nothing is written until the owner runs "
                                 "`python -m pipeline.publisher.accept clock <settings>`")
            else:
                self.trail.alert(now, "the clock is right again: writing")
                self.due, self.said = True, None
            self.held = held
        elif held is None and self.swept is not None and last != self.swept:  # `accept clock` moved it meanwhile
            self.due, self.said = True, None
        return held is not None

    def sizes(self, now):
        """Each kind's size, as the delete guard counts it: the files of a kind the target holds, the pages within
        `page_days` neither moved nor moving, and the keep record's rows, all of them. A refused delete is in no
        kind's size, as in none of its deletes; nor is a file there only by the seed's Incidents, so each kind counts
        what it would hold with no seed."""
        out = self.tables.refused() | self.tables.carried_only()
        return {"pages": self.tables.pages_held(document.site_time(now - self.settings.number("page_days") * DAY)),
                **{kind: len([path for path in self.files(kind) if path not in out]) for kind in KINDS},
                "kept": self.tables.kept_count()}

    def files(self, kind):
        """The target's files of one of the five kinds (`KINDS`): of the months, the `board/` files `MONTH` names, not
        the Board's others."""
        return [path for path in self.tables.paths(KINDS[kind]) if kind != "months" or MONTH.fullmatch(path)]

    def withhold(self, now, sizes, gone, leave):
        """The keep record withheld holds what it feeds. `gone`: each kind's count, what it loses of what it would hold
        with no seed (`board`). One alert when kinds begin to be withheld, one when they all go through again (kept in
        memory: a start says a hold again)."""
        least, share = self.settings.number("delete_least"), self.settings.number("delete_share")
        own = set() if leave else {kind for kind in gone if kept.withheld(sizes[kind], len(gone[kind]), least, share)}
        out = own | (FED if "kept" in own else set())
        if new := own - self.withheld:
            self.trail.alert(now, "deletes withheld, more than half of a kind: "
                             + ", ".join([f"{'keep record' if kind == 'kept' else kind} {len(gone[kind])} of {sizes[kind]}"
                                          for kind in sorted(new)]
                                         + [f"{kind} with the keep record" for kind in sorted(out - own) if "kept" in new])
                             + " (the files the Pipeline's own no longer make; with the seed, one the seed's Incidents"
                             " still feed is kept as last written, not written again; a file the record holds as the"
                             " seed's is not counted and is written with the seed's entries alone)"
                             + "; until the cause is gone or the owner runs "
                             "`python -m pipeline.publisher.accept deletes <settings>` once")
        elif self.withheld and not own:
            self.trail.alert(now, "the deletes go through again")
        self.withheld = own
        return out

    def remove(self, path, deleted, refused):
        """One delete; a refusal (a token without delete rights, the bucket away) leaves the file and its hash to the
        next whole pass, and the pass goes on: writing the week and the status after it matters more than a file
        nothing names."""
        try:
            self.tables.remove(self.target, path)
        except OSError as error:
            refused[path] = str(error)
            return False
        deleted.append(path)  # as each goes: a refusal never logs a delete not done
        return True

    def unscore(self, slug, deleted, refused):
        """The EPSS file and the cards of a page that is no page any more (deleted, or a move), with it: their only
        delete, so they have no size of their own in the delete guard and wait or go with their pages. True when none
        is left."""
        paths = [f"epss/{slug}.json"] + [f"og/{lang}/{slug}.png" for lang in card.LANGS]
        return all([self.tables.changed(path) is None or self.remove(path, deleted, refused) for path in paths])

    def refusals(self, now, before, refused, untried, deleted):
        """The refused deletes kept for the next pass: this pass's, and those still to delete it did not try (their kind
        withheld). One alert when deletes begin to be refused, one when none is (kept in the store: a start does not
        say it again), and one naming any no pass tries any more (a page past `page_days`: the bucket's own rule
        deletes `pages/` 370 days after the last write). A refused EPSS file or card whose page is on file again is
        wanted gone no more (it is that page's file): it leaves the kept ones and no alert names it."""
        with self.tables.writing():
            self.tables.keep_refused(set(refused) | (before & untried))
        after = self.tables.refused()
        given_up = sorted(path for path in before - after - set(deleted) if not (
            (slug := page_of(path)) and self.tables.changed(file_path("pages", slug)) is not None))
        dropped = f"{len(given_up)} refused delete{'s' if len(given_up) > 1 else ''} no longer tried (written again " \
                  f"or past page_days): {given_up[0]}" if given_up else ""
        if after and not before:
            first = min(refused) if refused else min(after)
            self.trail.alert(now, f"deletes refused, the pass goes on and tries them again at each whole pass: "
                             f"{len(after)}, the first {refused.get(first, first)}")
        elif before and not after:
            self.trail.alert(now, "no delete is refused now" + (f"; {dropped}" if dropped else ""))
        elif dropped:
            self.trail.alert(now, dropped)

    def coming(self):
        """Whether a Summary is still coming for an Incident that has none: the Summarizer is not told silent (the
        alert's own meaning, `watch.others`: no sign of life for `summarizer_silent_seconds`, counted from this
        start at the earliest) and does not say it can ask nothing (`Tables.asks_nothing`)."""
        return not (self.store.is_silent(SUMMARIZER) or self.tables.asks_nothing())

    def judged_nothing(self, address):
        """The document of an Incident on the Board the Summarizer has not served yet: the Processor's material, its CVSS
        pick, nothing judged (`document.document(facts)`), the values the Publisher reads made of that material by the
        settings' numbers, as the Summarizer makes them. None when the Processor holds none, or when it cannot be
        read: then passed over with one log line, as the Summarizer passes it over (its alert says it; one more here
        would say the same Incident twice). The store's own failure goes up."""
        try:
            facts = reading.incident(self.store.db, address, self.kinds, self.settings.numbers, self.vendors,
                                     self.news_hosts, self.cnas, indexes=self.indexes, unreadable=self.unreadable)
        except sqlite3.Error:
            raise
        except Exception as error:
            if address not in self.passed:
                self.passed.add(address)
                self.trail.write({"at": stamp(self.clock()), "incident": address, "outcome": "unreadable",
                                  "reason": f"{type(error).__name__}: {error}"[:self.settings.number("reason_chars")]})
            return None
        return facts and document.document(facts, None, self.settings.numbers)

    def board(self, now, wrote, deleted, sizes, read_rows):
        """The Board's files from the documents of the Incidents on the Processor's Board first seen within `page_days`
        (the site's one window for the Board and the pages, `web/board.mjs` `PAGE_DAYS`): each month's, the index, the
        months no longer held deleted, then the week, its rows and the status with the time now (last: the site reads
        a newer status than its week as a change). Done only once all are written: a refused write leaves the pass
        due. The documents and their indexes between are written while the pass may (`bulk`); what it leaves goes to
        the next pass, the Board's files and the status written all the same, and so does every delete. Every kind's
        deletes are decided before anything is written, and the delete guard withholds a kind's with the index naming
        it (`withhold`); they go after every write but the week's. The moves are written first, unless the keep record
        is withheld. The paths written and deleted are added to `wrote` and `deleted` as they go."""
        b = Sweep(now, sizes, document.site_time(now - self.settings.number("page_days") * DAY))
        b.mapped = self.served(read_rows)
        self.pages_written(b)
        self.pages_going(b)
        self.with_seed(b)
        site, data = self.settings.site_address, self.settings.data_address  # what the links begin with
        cves_shown = self.settings.number("cves_shown")  # of an entry's CVE IDs
        b.docs, b.index = check.documents(b.held, b.since_board, self.known, self.well_known, self.vendors,
                                          self.tables.aliases(), self.settings.number("product_page_min"), site, data,
                                          cves_shown)
        self.keep_record(b)
        # The listed pages within page_days, the Processor's or not: a page it let go is served still.
        b.sitemap = {"pages": {r["slug"]: {"first_seen": r["first_seen"], "changed": r["changed"]}
                               for r in b.held_rows if r["listed"] and r["first_seen"] >= b.since_board},
                     "products": check.product_pages(b.docs, self.settings.number("product_page_min"), site)}
        b.days, b.list_index = kept.lists(b.held_rows, b.since_keep, b.docs, self.settings.number("product_page_min"),
                                          site)
        b.maps = kept.months(b.held_rows, b.since_keep)
        b.shards = kept.cve_map(b.held_rows, b.shown, b.since_keep, b.since_board)
        self.epss_files(b)
        b.day_files = self.day_files(b)
        # The day files go with the months' deletes (they wait with them), not counted by the guard.
        b.gone = {"months": [path for path in self.files("months") if file_name("months", path) not in b.months]
                  + [path for path in self.tables.paths(DAYS) if path not in b.day_files],
                  "check": [path for path in self.files("check") if file_name("check", path) not in b.docs],
                  "pages": b.on_file, "kept": sorted(b.dropped),
                  "lists": [path for path in self.files("lists") if path not in b.days],
                  "sitemaps": [path for path in self.files("sitemaps") if path not in b.maps],
                  "cve_map": [path for path in self.files("cve_map") if path not in b.shards]}
        self.guard(b)
        refused = {}  # the deletes the target refuses in this pass: before the moves, whose own files go
        if "kept" not in b.out:  # the moves first, each marked and its row dropped once the target took it
            self.write_moves(b.moves, wrote, deleted, refused)
        self.write_board_files(b, wrote)
        self.write_kept(b, wrote)
        self.bulk(b.scores.items(), wrote)  # last: never before a page's own files
        self.write_cards(b, wrote)
        self.delete_files(b, deleted, refused)
        self.write_week(b, wrote)

    def served(self, read_rows):
        """The documents the Board's files are made of: each served one of `read_rows`, and the Processor's material
        of an Incident with none served yet (`judged_nothing`), but an Incident that waits for its Summary while one is
        coming."""
        # shortcut: an Incident with no document yet is read again at every pass of the Board's files; fine while the
        # Summarizer keeps up, a cache by its marks if a long pause leaves hundreds unserved. An Incident that waits
        # for its Summary is not on the Board while one is coming; with none coming it is shown with nothing judged,
        # as before.
        self.came = self.coming()
        # one read (`work` reads them, and writes from them the pages over the seed's): a document served between two
        # would be missed or doubled
        board_rows = [(address, made) for address, made in read_rows if not (self.came and waits(made))]
        return [made for _, made in board_rows if made is not None] + [made for address, served in board_rows if served is None
                                                if (made := self.judged_nothing(address))]

    def pages_written(self, b):
        """The pages written, but those whose file is a move now, and of them those whose file on record is this pass's
        document (`current`); with the page index, each page's first seen, the pages on the target and the seed's."""
        b.page_index = self.tables.page_index()
        b.first_seen = {row["slug"]: row["first_seen"] for row in b.page_index}
        b.on_target = {file_name("pages", path) for path in self.tables.paths(PREFIXES["pages"])}
        b.written = b.on_target - {row["slug"] for row in b.page_index if row["moved"]}
        # The Pipeline shows its document at an address once its own page file is written there. A page counts for a
        # survivor and for CVEs only while the file on record is this pass's document of it (`Tables.current`: a left
        # or refused rewrite is not).
        b.seeded = self.tables.seeded_pages()
        ours_written = b.written - b.seeded - self.tables.carried_move_slugs()
        current = [(slug, made["id"]) for made in b.mapped if made["first_seen"] >= b.since_board
                   and pages.on_board(made) and (slug := pages.slug(made["id"]))
                   in ours_written and self.tables.current(f"pages/{slug}.json", made)]
        b.current, b.current_ids = {slug for slug, _ in current}, {address for _, address in current}

    def pages_going(self, b):
        # The pages to delete, counted by those with a file; the pages guard is decided first, and when it withholds
        # them their rows stay. The keep record drops the rows of the pages deleted, those of a page the Processor
        # still holds with none served now, and by age: listed past page_keep_days, others past page_days.
        b.doomed = self.tables.doomed(b.since_board)
        # A move over a carried page waits, tried again each pass, until its survivor's page is the Pipeline's and the
        # Summarizer has taken the merge's mark and served what it serves.
        merged = self.tables.moves()
        stays = b.current - set(b.doomed) - {slug for slug, *_ in merged}
        b.moves = [move for move in merged if move[0] not in b.seeded
                   or pages.slug(move[2]) in stays and self.tables.settled(move[2])]
        b.leave = self.tables.leave() is not None
        b.on_file = [slug for slug in b.doomed if slug in b.written]
        b.before = self.tables.refused()
        b.pages_out = not b.leave and kept.withheld(b.sizes["pages"], len([slug for slug in b.on_file
                                                                           if f"pages/{slug}.json" not in b.before]),
                                                    self.settings.number("delete_least"),
                                                    self.settings.number("delete_share"))
        b.going = (set() if b.pages_out else set(b.doomed)) | {slug for slug, *_ in b.moves}
        b.shows = b.current - b.going

    def with_seed(self, b):
        """The seed's Incidents beside the Pipeline's own: those still on the Board's files (`carried`) and all of them
        by slug, those retired and those off the Board's files by their CVEs; the documents the Board holds (`held`),
        oldest first, and by month."""
        # The seed's Incidents, each until it ages out of the Board's days as any other. At its address, one row: the
        # carried one while the page there is the seed's (or none), the Pipeline's for good once its own file is there
        # (its page, or its move to a page it shows: the carried bytes are gone). At another address, off the Board's
        # files in each pass where every CVE it holds is on a page the Pipeline shows; its page stays as it is.
        seed_made = self.tables.carried(b.since_board)
        b.slugs = {pages.slug(made["id"]): made for made in seed_made}
        b.retired = self.tables.carried_slugs() & (b.on_target - b.seeded)  # of any age
        if b.retired:
            with self.tables.writing():
                self.tables.retire(b.retired, b.now)
        own = {pages.slug(made["id"]) for made in b.mapped}
        cves = {pages.slug(cve) for made in b.mapped if pages.slug(made["id"]) in b.shows for cve in made["cves"]}
        b.off = {slug for slug, made in b.slugs.items() if slug not in own and made["cves"]
                 and {pages.slug(cve) for cve in made["cves"]} <= cves}
        b.carried = [made for slug, made in b.slugs.items() if slug not in b.retired | b.off]
        waiting = {pages.slug(made["id"]) for made in b.carried}  # the Pipeline's own there waits beside it
        with_carried = [made for made in b.mapped if pages.slug(made["id"]) not in waiting] + b.carried
        b.held = sorted((made for made in with_carried if made["first_seen"] >= b.since_board),
                        key=lambda made: (made["first_seen"], made["id"]))
        b.months, b.dated = {}, {}
        for made in b.held:
            b.months.setdefault(made["first_seen"][:7], []).append(made)
            b.dated.setdefault(made["first_seen"][:10], []).append(made)

    def keep_record(self, b):
        """The keep record as this pass leaves it: the pages shown, the rows kept fresh, the keep days' start, the rows
        of the pages deleted, the rows dropped, and the rows held."""
        # The pages the site serves now: each keeps a row, listed or not; the sitemaps list some. The keep record as
        # this pass leaves it: those rows, and the others but the ones it drops.
        b.shown = [made for made in b.held if made.get("summary") and pages.on_board(made)
                   and (slug := pages.slug(made["id"])) in b.written and slug not in b.going]
        # A carried page off the Board's files by its CVEs is served still: its keep row as a shown page's.
        serving = b.shown + [b.slugs[slug] for slug in sorted(b.off - b.retired) if b.slugs[slug].get("summary")
                             and pages.on_board(b.slugs[slug]) and slug in b.written and slug not in b.going]
        b.fresh = [self.kept_row(made) for made in serving]
        rows_now = {r["slug"]: r for r in self.tables.kept_rows()} | {r["slug"]: r for r in b.fresh}
        b.since_keep = document.site_time(b.now - self.settings.number("page_keep_days") * DAY)
        of_page = lambda slug: slug in rows_now and rows_now[slug]["first_seen"] == b.first_seen[slug]  # its own row
        b.doomed_rows = {slug for slug in b.doomed if of_page(slug)}
        # A page moved leaves the keep record (no page now, its CVEs the survivor's): its row, whichever Incident it
        # was kept for (the file is the move now), goes with the move's write.
        moving_rows = {slug for slug, *_ in b.moves if slug in rows_now}
        dropped = (set(self.tables.unkept(b.since_board, {made["id"] for made in serving})) | b.doomed_rows
                   | moving_rows
                   | {slug for slug, r in rows_now.items()
                      if r["first_seen"] < (b.since_keep if r["listed"] else b.since_board)})
        if b.pages_out:
            dropped -= b.doomed_rows
        b.dropped = dropped
        b.held_rows = [r for slug, r in sorted(rows_now.items()) if slug not in b.dropped]

    def epss_files(self, b):
        """FIRST's EPSS values in files of their own, no document's (`scores`): a changed value writes these alone. One a
        shown page, `cves` {} when none of its CVEs has a value (the site tells it from no file); FIRST's day and
        model version in each, so each is written again once a day. None before the Processor kept a file. A CVE's
        entry with a shown rise (`shown_rises`) carries it too. `rises`, board/epss-rises.json: of each shown Incident
        not attacked with a shown rise, its largest, then latest; newest first, then the larger amount (then by slug,
        so the same rises give the same bytes)."""
        stated, values = (self.epss and self.tables.epss(self.epss)) or ({}, None)
        rose = self.shown_rises(stated, values or {})
        b.scores = {f"epss/{pages.slug(made['id'])}.json":
                    stated | {"cves": {cve: values[cve] | (rose[cve][1] if cve in rose else {})
                                       for cve in made["cves"] if cve in values}}
                    for made in b.shown} if values is not None else {}
        rises = []
        for made in b.shown:
            mine = [(*rose[cve], cve) for cve in made["cves"] if cve in rose]
            if mine and not made["attacked"]:
                amount, rise, cve = max(mine, key=lambda one: (one[0], one[1]["now_date"]))
                rises.append((amount, {"slug": pages.slug(made["id"]), "id": made["id"], "cve": cve} | rise))
        rises.sort(key=lambda one: one[1]["slug"])
        rises.sort(key=lambda one: (one[1]["now_date"], one[0]), reverse=True)
        b.rises = {"score_date": stated.get("score_date"), "rises": [entry for _, entry in rises]}

    def shown_rises(self, stated, values):
        """{a CVE: (its rise's amount, {was, now, was_date, now_date})} of the shown rises: a row of the Processor's
        risers of `epss_rise` or more, its day within the last `epss_rise_days` days up to FIRST's day today (its own
        included), whose CVE today still scores its `was` + `epss_rise` or more; of several, the latest. Its `now` and
        `now_date` the row's (the day it rose); its texts as kept. None with no day stated."""
        try:
            today = datetime.date.fromisoformat(stated.get("score_date", "")[:10])
        except ValueError:
            return {}
        bar = decimal.Decimal(str(self.settings.number("epss_rise")))
        since = today - datetime.timedelta(days=self.settings.number("epss_rise_days") - 1)
        rose = {}
        for day, cve, was, now, was_date in self.tables.risers(since.isoformat(), today.isoformat()):  # oldest first
            was_n, now_n, score = (score_of(text) for text in (was, now, values.get(cve, {}).get("epss")))
            if None not in (was_n, now_n, score) and now_n - was_n >= bar and score >= was_n + bar:
                rose[cve] = (now_n - was_n, {"was": was, "now": now, "was_date": was_date, "now_date": day})
        return rose

    def guard(self, b):
        """The delete guard's word on this pass (`withhold`), each kind counted as it would be with no seed: the kinds
        whose deletes it withholds (`out`), what keeps a withheld kind's files as last written (`unheld`), and the
        record's word for each file written (`fed`)."""
        site, data = self.settings.site_address, self.settings.data_address  # what the links begin with
        cves_shown = self.settings.number("cves_shown")  # of an entry's CVE IDs
        # The guard counts each kind as it would with no seed: of its files but those there only by the seed's
        # Incidents, the ones this pass would not make from the Pipeline's own alone, deleted or written again with
        # the seed's; the keep record's rows but the seed's. Each kind's files as the Pipeline's own alone make them:
        # the same builds over its own Incidents and its own keep rows (a file both feed is its own only where its own
        # alone would make it).
        carried_only = self.tables.carried_only()
        carried_slugs = {pages.slug(made["id"]) for made in b.carried}
        theirs = {file_name("pages", path) for path in carried_only if path.startswith(PREFIXES["pages"])} | carried_slugs
        own_held = [made for made in b.held if pages.slug(made["id"]) not in carried_slugs]
        own_docs = check.documents(own_held, b.since_board, self.known, self.well_known, self.vendors,
                                   self.tables.aliases(), self.settings.number("product_page_min"), site, data,
                                   cves_shown)[0] if b.carried else b.docs
        own_rows = [r for r in b.held_rows if r["slug"] not in theirs]
        own_now = {"months": {file_path("months", made["first_seen"][:7]) for made in own_held},
                   "check": {file_path("check", s) for s in own_docs},
                   "lists": set(kept.lists(own_rows, b.since_keep, own_docs, self.settings.number("product_page_min"),
                                           site)[0]),
                   "sitemaps": set(kept.months(own_rows, b.since_keep)),
                   "cve_map": set(kept.cve_map(own_rows,
                                               [made for made in b.shown if pages.slug(made["id"]) not in theirs],
                                               b.since_keep, b.since_board))}
        own_gone = {kind: [path for path in self.files(kind) if path not in carried_only and path not in own_now[kind]]
                    for kind in KINDS} | {"pages": b.on_file, "kept": sorted(b.dropped - theirs)}
        # A delete refused before is tried again and counted by the guard no more: a token without delete rights must
        # not hold a kind and its index.
        b.out = self.withhold(b.now, b.sizes, {kind: [item for item in items
                                                      if (f"pages/{item}.json" if kind == "pages" else item)
                                                      not in b.before] for kind, items in own_gone.items()}, b.leave)
        # A withheld kind's file that loses the Pipeline's own is not written again with the seed's alone either: it
        # stays as last written, as it would with no seed, where it is a delete withheld. The kinds the guard holds,
        # before a pass that leaves work holds every delete (`delete_files`).
        as_written = {path for kind in b.out - {"pages", "kept"} for path in own_gone.get(kind, [])}
        b.unheld = lambda files: ((path, value) for path, value in files if path not in as_written)
        # The record of the files there only by the seed's Incidents goes with each file's write (`Tables.put`), so a
        # pass stopped between two writes leaves none unrecorded: a file is the seed's when the Pipeline's own alone
        # would not make it in this pass.
        mine_now = set().union(*own_now.values())
        b.fed = lambda path: path not in mine_now

    def write_moves(self, moves, wrote, deleted, refused):
        """The moves, each marked and its row dropped once the target took it."""
        for slug, address, survivor, at in moves:
            if self.tables.put(self.target, f"pages/{slug}.json", {"id": address, "moved_to": pages.slug(survivor),
                                                                   "moved_to_id": survivor,
                                                                   "moved": document.site_time(at)}, fed=False):
                wrote.append(f"pages/{slug}.json")
            self.unscore(slug, deleted, refused)  # a move is no page: its EPSS file and cards go (refused: tried again)
            with self.tables.writing():
                self.tables.mark_moved(slug)
                self.tables.drop_kept([slug])
            # Its own fields as written, but where it leads.
            for old, move in self.tables.carried_moves_to(slug):
                again = move | {"moved_to": pages.slug(survivor), "moved_to_id": survivor}
                if self.tables.put(self.target, f"pages/{old}.json", again):
                    wrote.append(f"pages/{old}.json")
                with self.tables.writing():
                    self.tables.carry_move(old, again)

    def write_cards(self, b, wrote):
        """The link-preview cards of the pages shown, in each language, the newest first seen first: each drawn and
        written only when its inputs changed (`card.inputs`: their hash is the card's record), at most
        `cards_per_pass` of them; the rest at the next passes. Not within `bulk_seconds` (`spare`): the cards' own
        bound is their count, and no index names them."""
        drawn, most = 0, self.settings.number("cards_per_pass")
        for made in sorted(b.shown, key=lambda made: (made["first_seen"], made["id"]), reverse=True):
            for lang in card.LANGS:
                if drawn >= most:
                    return
                path = f"og/{lang}/{pages.slug(made['id'])}.png"
                if self.tables.put(self.target, path, card.inputs(made, lang), draw=card.draw):
                    wrote.append(path)
                    drawn += 1

    def day_files(self, b):
        """{path: value} of the day files: `board/days/<day>.json`, the Board's Incidents first seen on that day (UTC)
        within `page_days`, each light only while its page is this pass's document (`shows`), else whole; and
        `board/days/<day>.search.json`, what the site's search reads of each (`rows.search_text`), by id."""
        files = {}
        for day, incidents in b.dated.items():
            files[f"{DAYS}{day}.json"] = {"incidents": [rows.light(made) if paged(b, made) else made
                                                        for made in incidents]}
            files[f"{DAYS}{day}.search.json"] = {"texts": {made["id"]: rows.search_text(made) for made in incidents}}
        return files

    def write_board_files(self, b, wrote):
        """The months and the day files, then their index; then the check documents and theirs."""
        self.put_all(b.unheld((file_path("months", month), {"incidents": incidents})
                              for month, incidents in b.months.items()), wrote, b.fed)
        self.put_all(b.day_files.items(), wrote)  # before the index: it never names a day not stored
        if "months" not in b.out and self.tables.put(self.target, "index.json", {
                "months": sorted(b.months), "days": {day: len(incidents) for day, incidents in b.dated.items()}}):
            wrote.append("index.json")
        self.bulk(b.unheld((file_path("check", s), doc) for s, doc in b.docs.items()), wrote, b.fed)
        if "check" not in b.out:
            self.bulk([("check/index.json", b.index)], wrote)

    def write_kept(self, b, wrote):
        """The keep record, then what it feeds: the sitemap and its IndexNow post, the day lists and their index, the
        month maps and the CVE map."""
        with self.tables.writing():
            self.tables.keep(b.fresh)
            if "kept" not in b.out:
                self.tables.drop_kept(b.dropped - b.doomed_rows)
        if "kept" not in b.out:  # what the keep record feeds waits with it
            if "pages" not in b.out:
                self.bulk([("sitemap.json", b.sitemap)], wrote)
            if "pages" not in b.out and self.indexnow and not self.left:  # what waits for the pages waits with sitemap.json
                self.tell(b.now, b.sitemap["pages"])
            # The days before their index: the index never names a day not stored.
            self.bulk(b.unheld(b.days.items()), wrote, b.fed)
            if "lists" not in b.out:
                self.bulk([("lists/index.json", b.list_index)], wrote)
            # The month maps before the CVE map: edge/page.mjs keeps a frozen page by its month map, so a CVE never
            # points at one its month map does not hold yet.
            self.bulk(b.unheld(b.maps.items()), wrote, b.fed)
            self.bulk(b.unheld(b.shards.items()), wrote, b.fed)

    def delete_files(self, b, deleted, refused):
        """Every delete of the pass, after every write but the week's: the five kinds' files (`KINDS`, in its order),
        once the indexes stopped naming them, then the pages and their EPSS files and cards; then the refused deletes
        kept for the next pass (`refusals`)."""
        # an index not written names its files still: no delete before a pass writes them all
        held_back = b.out | set(b.gone) if self.left else b.out
        for kind in KINDS:  # after the indexes stopped naming them
            if kind not in held_back:
                for path in b.gone[kind]:
                    self.remove(path, deleted, refused)
        if "pages" not in held_back:  # the pages last, once nothing names them; an index row with no file goes too
            for slug in b.doomed:
                kept_out = [slug] if slug in b.doomed_rows else []
                if (slug in b.written and not self.remove(f"pages/{slug}.json", deleted, refused)
                        or not self.unscore(slug, deleted, refused)):  # its EPSS file and cards after it
                    # Its index row stays (tried again while within page_days); its kept row goes, or the page, kept
                    # listed past page_days, would come back in the sitemaps and the CVE map.
                    with self.tables.writing():
                        self.tables.drop_kept(kept_out)
                    continue
                with self.tables.writing():
                    self.tables.unindex(slug)
                    self.tables.drop_kept(kept_out)
            # A refused EPSS file or card nothing above tried (its slug doomed no more, its move no more to write) is
            # tried again while its page is no page: not on file, or a move. A page on file again keeps it.
            moved = {row["slug"] for row in b.page_index if row["moved"]} | {slug for slug, *_ in b.moves}
            for path in sorted(self.tables.refused() - set(b.scores) - set(deleted) - set(refused)):
                if (slug := page_of(path)) and (slug in moved or self.tables.changed(file_path("pages", slug)) is None):
                    self.remove(path, deleted, refused)
        # The files a withheld kind would have deleted: a refused one among them stays refused, untried; and with the
        # pages withheld or work left, every refused EPSS file or card not deleted or written again in this pass.
        untried = {f"pages/{item}.json" if kind == "pages" else item for kind in held_back - {"kept"} if kind in b.gone
                   for item in b.gone[kind]} | ({path for path in self.tables.refused() if page_of(path)}
                                                - set(deleted) if "pages" in held_back else set())
        self.refusals(b.now, b.before, refused, untried, deleted)

    def write_week(self, b, wrote):
        """The known vendors' file, then the week, its rows and the status, last; the pass kept as whole."""
        site, data = self.settings.site_address, self.settings.data_address  # what the links begin with
        cves_shown = self.settings.number("cves_shown")  # of an entry's CVE IDs
        now, held = b.now, b.held
        state = {"total": len(held) - sum(1 for made in b.carried if not pages.on_board(made))} | (
            {"summaries": "paused"} if self.tables.paused() else {})
        status = {"updated": document.site_time(now)} | state
        since = document.site_time(now - self.settings.number("recent_days") * DAY)
        incidents = [made for made in held if made["first_seen"] >= since]
        week = {"since": since, "status": status, "incidents": incidents}
        number = self.settings.number
        whole = rows.whole(incidents, now, number("rows_whole_newest"), number("highlights"), number("highlight_days"),
                           self.settings.numbers)
        # A row is light only while its page file is this pass's document and stays (`paged`: the record's hash, not a
        # move or delete of this pass), so the site that opens a light row by its page always finds the same document;
        # else (left by `bulk_seconds`, refused, not written yet, no Summary, no page) whole, whatever its size. One
        # whole by rank is light past `rows_whole_bytes`.
        cap = number("rows_whole_bytes")

        def row(made):
            whole_here = not paged(b, made) or made["id"] in whole and len(encode(made)) <= cap
            return made if whole_here else rows.light(made)
        # The first file holds the newest `rows_first` by first seen, to the end of the day the count falls in, and
        # the Highlights; `through` names that day, the oldest wholly in it (the site reads the older from
        # board/days/). A week of no more is whole, with no `through`.
        first, through = incidents, {}
        if len(incidents) > number("rows_first"):
            day = incidents[-number("rows_first")]["first_seen"][:10]  # oldest first: the count's oldest
            highlighted = rows.whole(incidents, now, 0, number("highlights"), number("highlight_days"),
                                     self.settings.numbers)
            first = [made for made in incidents if made["first_seen"][:10] >= day or made["id"] in highlighted]
            through = {"through": day}
        light = week | {"incidents": [row(made) for made in first]} | through
        picks = {"since": (picked := document.site_time(now - number("picker_days") * DAY)),
                 "products": products.picker(held, picked)}
        counts = {"since": (others_since := document.site_time(now - number("others_days") * DAY)),
                  "counts": products.others(held, others_since, number("others_least"))}
        if self.vendor_file is not None and self.tables.put(self.target, "vendors.json", self.vendor_file):
            wrote.append("vendors.json")  # before the week, whose names it spells; never withheld or deleted
        # The week and its rows carry the status: they go last with it, so a refused file before them never leaves a
        # week newer than status.json.
        for path, value in (("board/products.json", picks), ("board/others.json", counts),
                            ("board/feed.json", feeds.feed(held, number("feed_limit"))),
                            ("board/feed-all.json", feeds.feed_all(held, number("feed_all_limit"), self.vendors, site, data,
                                                                   cves_shown)),
                            ("board/epss-rises.json", b.rises),  # always written: its `rises` empty when none
                            ("board/recent.json", week), ("board/rows.json", light), ("status.json", status)):
            if self.tables.put(self.target, path, value):
                wrote.append(path)
        # Kept as the time the pass ended, not began: a long pass is never taken for a jumped clock at the next.
        ended = self.clock()
        with self.tables.writing():
            self.tables.keep_swept(ended)
            if b.leave and not self.left:
                self.tables.end_leave()
        self.due, self.state, self.swept = False, state, ended

    def tell(self, now, listed):
        """One IndexNow post of the sitemap-listed pages written since the last, every `sweep_minutes` at most by the
        time the store keeps (a start or a pass refused after its post does not post again); the rest waiting go
        untold, but those past the cap, which wait for the next. The first pass of an empty record tells none. A
        failed post is logged, not tried again."""
        key, post = self.indexnow
        last = self.tables.indexnow_told()
        if last is not None and now - last < self.settings.number("sweep_minutes") * 60:
            return
        waiting = self.tables.indexnow_waiting()
        if last is None:
            gone = waiting
        else:
            told = [slug for slug in waiting if slug in listed][:self.settings.number("indexnow_urls") // 2]
            gone = told + [slug for slug in waiting if slug not in listed]
            if told:
                site = self.settings.site_address
                # A page's two addresses: the site's search languages (`edge/shared.mjs` SEARCH_LANGS, `web/board.mjs`
                # `langPrefix`), not a setting: another would tell an address the site does not serve.
                payload = {"host": site.split("//")[1], "key": key, "keyLocation": f"{site}/{key}.txt",
                           "urlList": [f"{site}{lang}/i/{slug}" for slug in told for lang in ("", "/en")]}
                try:
                    post(INDEXNOW, payload)
                except Exception as error:  # whatever the host does, the pass goes on (request.send's rule)
                    status = f" {error.code}" if isinstance(error, urllib.error.HTTPError) else ""  # 403: no key file
                    self.trail.note(now, None, f"IndexNow: the post failed: {type(error).__name__}{status}")
        with self.tables.writing():
            self.tables.keep_told(gone, now)

    def put_all(self, items, wrote, fed=None):
        """Writes each (path, value), adding each path written to `wrote` as it goes; `fed(path)`, the record's word
        for each (`Tables.put`)."""
        for path, value in items:
            if self.tables.put(self.target, path, value, fed=fed(path) if fed else None):
                wrote.append(path)

    def spare(self):
        """Whether the pass may still spend time on its documents (the Incidents' pages, the check documents, the day
        lists, the sitemaps' months, the CVE map, and the indexes that name them): less than `bulk_seconds` spent on
        their writes so far, so it always writes one. Once not, the rest waits for the next pass (`left`), which goes
        on where this one stopped; the Board's files and the status are written all the same, last as ever."""
        self.left = self.spent >= self.settings.number("bulk_seconds")
        return not self.left

    def bulk(self, items, wrote, fed=None):
        """Writes each (path, value) of the documents as `put_all` does, while the pass may (`spare`), each write's time
        spent. Left once, every later one is left too: an index is never written before the files it names, and the
        next pass writes again only what it hashes differently."""
        for path, value in items:
            if not self.spare():
                return
            began = self.clock()
            if self.tables.put(self.target, path, value, fed=fed(path) if fed else None):
                wrote.append(path)
            self.spent += self.clock() - began

    def kept_row(self, made):
        changed = document.site_time(self.tables.changed(f"pages/{pages.slug(made['id'])}.json"))
        return kept.row(made, changed, kept.sitemap_worthy(made, self.settings.number("sitemap_sites")),
                        self.settings.site_address, self.settings.number("cves_shown"))

    def has_page(self, address, made, now):
        """A Summary, on the Processor's Board, first seen within `page_days` (the site's `hasPage`)."""
        return bool(made.get("summary") and self.tables.on_board(address, made["first_seen"])
                    and made["first_seen"] >= document.site_time(now - self.settings.number("page_days") * DAY))

    def page(self, address, made, now, whole=True):
        """`pages/<slug>.json`: the document as the Summarizer served it, the Processor's distribution rows in it, with
        `changed`, when its fields last changed. Over a page the seed carried only in a whole pass (`whole`) and for
        an Incident on the site's Board (`pages.on_board`): its index row, its tell and its keep row wait with it."""
        slug = pages.slug(made["id"])
        path = f"pages/{slug}.json"
        over_seed = (self.tables.is_seeded(path) or self.tables.is_carried(slug)) and not (whole and pages.on_board(made))
        if not self.has_page(address, made, now) or over_seed:
            return []
        self.tables.index_page(slug, address, made["first_seen"])
        began = self.clock()
        wrote = self.tables.put(self.target, path, made, now, stamp="changed", tell=slug if self.indexnow else None,
                                fed=False)
        self.spent += self.clock() - began
        self.tables.indexed(slug, address, made["first_seen"])
        if pages.on_board(made):  # kept at once: the Processor may let it go before the next sweep
            self.tables.keep([self.kept_row(made)])
        return [path] if wrote else []


def poster(settings):
    """IndexNow's post: JSON, straight to the host, within `indexnow_deadline_seconds`; a non-2xx answer raises."""
    open_address, agent = request.opener().open, f"{settings.client} (+{settings.contact})"

    def post(address, payload):
        asked = urllib.request.Request(address, json.dumps(payload).encode("utf-8"),
                                       {"Content-Type": "application/json; charset=utf-8", "User-Agent": agent})
        with open_address(asked, timeout=settings.number("indexnow_deadline_seconds")):
            pass
    return post


def file_path(kind, name):
    """The path of a kind's file (`PREFIXES`) of a name: `file_path("pages", slug)` is `pages/<slug>.json`."""
    return f"{PREFIXES[kind]}{name}.json"


def file_name(kind, path):
    """The name a kind's file is of, as `file_path` makes its path: the path but its prefix and its `.json`."""
    return path[len(PREFIXES[kind]):-len(".json")]


def page_of(path):
    """The slug of the page a file of its own belongs to (its EPSS file, a card), else None."""
    if path.startswith(PREFIXES["epss"]):
        return file_name("epss", path)
    return found[1] if (found := CARD.fullmatch(path)) else None


def score_of(text):
    """An EPSS score as the files write it (text), as a number exact to its digits; None when it is not one."""
    try:
        value = decimal.Decimal(text)
    except (decimal.InvalidOperation, TypeError):
        return None
    return value if value.is_finite() else None


def paged(b, made):
    """Whether a row may be light: its page file on record is this pass's document of this Incident (`current_ids`:
    another address may share its slug) and is neither moved nor deleted in the pass."""
    return made["id"] in b.current_ids and pages.slug(made["id"]) in b.shows


def waits(made):
    """Whether an Incident's served document (None: none served) waits for its Summary: it has none, and is not told
    given up."""
    return made is None or (made.get("summary") is None and not (made.get("summary_error") or {}).get("final"))


def open(settings_path, clock, target, environ=os.environ, post=None):
    """`post`: for tests (no request leaves them); the service passes none."""
    settings = Settings(settings_path)
    indexnow = None
    if settings.indexnow:  # refused at start, the key never written: switched on, it must be one
        key = environ.get(INDEXNOW_KEY, "")
        if not KEY.fullmatch(key):
            raise SettingsError(f"indexnow = true: {INDEXNOW_KEY} missing or not 32 lowercase hex characters")
        indexnow = (key, post or poster(settings))
    vendors, news_hosts, cnas = lists(settings)
    try:
        well_known = json.loads(settings.well_known.read_text("utf-8")) if settings.well_known else None
        Known.read(settings.well_known)  # the shape the Summarizer reads it in, or a refusal that names it
    except (OSError, ValueError) as error:
        raise SettingsError(f"well_known: {error}") from None
    for key in ("picker_days", "others_days"):  # the Board's files hold page_days: a longer window would claim more
        if settings.number(key) > settings.number("page_days"):
            raise SettingsError(f"{key} = {settings.number(key)}: more than page_days ({settings.number('page_days')})")
    if settings.number("page_keep_days") < settings.number("page_days"):  # a listed page is kept past its days
        raise SettingsError(f"page_keep_days = {settings.number('page_keep_days')}: less than page_days "
                            f"({settings.number('page_days')})")
    store = Store(settings.store, settings.number("store_wait_seconds"))
    try:
        return Publisher(settings, store, target, clock, Trail(settings.log_dir / PUBLISHER, settings.number("log_days")),
                         vendors, news_hosts, cnas, well_known, indexnow,
                         listed(settings.unreadable_hosts, "unreadable_hosts"))  # the Summarizer's one loader
    except BaseException:
        store.close()
        raise
