"""The Processor's own tables in the shared SQLite file. Nobody else writes them, but for the Summarizer deleting the
marks every reader has taken; of the Fetcher's tables the Processor writes only what the store gives it to write:
Asked addresses, the deletion of answers, its sign of life."""

import json
from collections import namedtuple
from contextlib import contextmanager

from pipeline import brief, mentions, scores
from pipeline.pacing import host_of, url_key
from pipeline.processor import distros, readers, states
from pipeline.processor.linking import KEV, LINK, NVD, landing_key
from pipeline.records import RECORDS
from pipeline.store import FOR_PUBLISHER, PROCESSOR, body_bytes  # FOR_PUBLISHER moved: the Summarizer reads it too
from pipeline.store import columns, has_table, writing


SUMMARY = "summary"  # in `position`: how far the Summarizer's table is read
NAMED = "named"  # in `position`: how far the Summarizer's table of named pages is read
JUDGED = "judged"  # in `position`: how far the Summarizer's table of judged notice items (`mention_kind`) is read
# An Incident `groups` gives: when it was first seen, how many CVEs it holds, the earliest and the latest Published.
Group = namedtuple("Group", "incident first_seen cves earliest latest")


class Kept(namedtuple("Kept", "hash text")):
    """A CVE's record, or what a Source says of a CVE, as last kept (`record`, `fact`): its hash and its JSON."""
    __slots__ = ()

    @property
    def facts(self):
        """The facts, decoded at each reading: a caller that only tests for one, or compares hashes, decodes none."""
        return json.loads(self.text)

SCHEMA = """
-- Where the Processor is. "processor": the last answer worked; it moves in the transaction that writes the last of
-- that answer's changes. "summary": the number of the last row read of the Summarizer's table. "named": the same of
-- the Summarizer's table of named pages.
CREATE TABLE IF NOT EXISTS position (
    part TEXT PRIMARY KEY,
    answer INTEGER NOT NULL
);
-- Per address, the body of the last answer worked: one that comes again is a repeat without being opened. The body's
-- hash and not its row's number, which the store uses again once a body is deleted.
CREATE TABLE IF NOT EXISTS worked (
    address TEXT PRIMARY KEY,
    body BLOB NOT NULL,
    at REAL NOT NULL  -- when that answer was received
);
-- Per Source that is a log, the newest entry worked: an entry is worked once, however often the log is read.
CREATE TABLE IF NOT EXISTS cursor (
    source TEXT PRIMARY KEY,
    entry TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL UNIQUE,  -- what it was started as: a CVE id, or the address of the item that started it
    first_seen REAL NOT NULL,      -- when the answer that started it was received
    -- Its own date, as an item has one. Not the time an answer was received: started again, it gets no new date.
    origin REAL NOT NULL,          -- the own date of the item that started it
    published REAL NOT NULL,       -- the earliest own date among its Mentions within keep_days before `origin`
    -- 1: that date is a day alone, its source stated no time (`mention.day`); the document says the day, and the site
    -- draws no time. Written with `published`.
    origin_day INTEGER NOT NULL DEFAULT 0,
    published_day INTEGER NOT NULL DEFAULT 0,
    -- On the Board: all the Processor decides about showing. Whether it is news is the Summarizer's.
    shown INTEGER NOT NULL,        -- 1: it holds a CVE's record, a listing as attacked or an entry of a notice Source
    -- `said`: what its Summary says, as last read: 1 an Incident, 0 none, NULL nothing yet. Also 1 when the Summarizer
    -- gave its Summary up for good with nothing read yet: the Processor writes it (`given_up`), and the Incident goes
    -- on the Board with its source's own text, as when the Summarizer is stopped. A Summary read later still rules.
    said INTEGER,
    board INTEGER GENERATED ALWAYS AS (shown OR said IS 1) VIRTUAL,  -- 1: on the Board
    -- Set by machine and nothing more: how an Incident ranks (its level, its priority) is judged where the model
    -- takes part. Its CVSS scores are picked by machine from what Sources give.
    attacked INTEGER NOT NULL DEFAULT 0,  -- 1: the label "attacked": the catalog of attacked CVEs lists one of its CVEs
    urgent INTEGER NOT NULL DEFAULT 0,    -- 1: an estimate, used only for how long its addresses are tracked
    -- JSON in the site's shape (`pipeline.scores.shape`): its CVEs in order, its score, the CVE that holds it. Written
    -- by Tables itself at every change of its CVEs, of their records and of their catalog and NVD rows (`rescore`).
    scores TEXT NOT NULL DEFAULT '{"cves": []}',
    -- The Brief's text (`pipeline.brief`): the description of its first CVE whose record is kept, else what its first
    -- item says. Written by Tables at the end of every write transaction that changed what it is made of (its CVEs,
    -- their records, its Mentions); NULL: not written (tables not told the Sources' kinds), and the reader picks.
    brief TEXT,
    -- Its list of Mentions and its lead Mention's address (`pipeline.mentions.stored`): JSON, every field of each
    -- Mention as the Summarizer's reading makes it, its judgments left out. Written by Tables as the Brief's text is,
    -- and at every change of a story's points and of where a kept page landed; NULL: not written (tables not told).
    mentions TEXT,
    lead TEXT,
    -- Two terms of the Highlights score that a machine gives, made of that list and written with it: the most points
    -- among its Mentions (a story's; 0: none), and its attention, from their kinds and those points with the
    -- settings' weights and cap (`attention_*`). NULL: no list written.
    points INTEGER,
    attention REAL,
    -- JSON in the site's shape: its distribution rows and their credit line (`distro_rows`, `distro_credits`), {}
    -- when none, made by machine from what the distributions say of its CVEs and the release table. Written by Tables
    -- at every change of its CVEs and of their lines, at a lookup's read, and once a day (`redistro`).
    distro TEXT NOT NULL DEFAULT '{}'
);
-- Those whose Summary says they are none: kept with that answer until their tracking ends.
CREATE INDEX IF NOT EXISTS incident_none ON incident (first_seen) WHERE said = 0;
CREATE INDEX IF NOT EXISTS incident_published ON incident (published);
-- Each CVE is in one Incident.
CREATE TABLE IF NOT EXISTS incident_cve (
    cve TEXT PRIMARY KEY,
    incident INTEGER NOT NULL REFERENCES incident (id),
    product TEXT  -- its Product, "vendor:product": the first its record names; when it names none, its Summary's
);
CREATE INDEX IF NOT EXISTS incident_cve_incident ON incident_cve (incident);
CREATE INDEX IF NOT EXISTS incident_cve_product ON incident_cve (product);
-- What an item was when it was last worked: the hash of its extract. All the Processor compares a new one with.
CREATE TABLE IF NOT EXISTS item (
    source TEXT NOT NULL,
    id TEXT NOT NULL,
    hash BLOB NOT NULL,
    PRIMARY KEY (source, id)
) WITHOUT ROWID;
-- What a Source says about an Incident: one item of it. An item is a Mention of every Incident its keys lead to.
CREATE TABLE IF NOT EXISTS mention (
    incident INTEGER NOT NULL REFERENCES incident (id),
    source TEXT NOT NULL,
    item TEXT NOT NULL,
    address TEXT,
    title TEXT,
    date REAL,  -- the item's own
    day INTEGER NOT NULL DEFAULT 0,  -- 1: written as a day alone; `date` is midnight UTC of that day, no time of its
    text TEXT,
    own INTEGER NOT NULL DEFAULT 0,  -- 1: the item's own Incident, where the CVEs go that it names and nobody holds
    points INTEGER,  -- a story's, as its Sources give them
    cves TEXT,  -- the CVEs its entry named (JSON), its whole content included: placed again, it names them again
    PRIMARY KEY (incident, source, item)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mention_item ON mention (source, item);
CREATE INDEX IF NOT EXISTS mention_address ON mention (address);
-- What a CVE's record said when it was last read, whichever Incident holds the CVE. Kept when an Incident is dropped
-- for its age, so that an item naming the CVE again is told by its date at once.
CREATE TABLE IF NOT EXISTS record (
    cve TEXT PRIMARY KEY,
    hash BLOB NOT NULL,
    published REAL,
    facts TEXT NOT NULL,  -- JSON, as the reader gives it
    updated REAL,         -- the record's own dateUpdated: beside the facts, so that it changes no hash
    -- the whole record as received (JSON), beside the facts for the same reason
    whole TEXT
);
-- A CVE's record that is asked for now: asked when the CVE list names the CVE (or once when an Incident takes a CVE
-- whose record is not kept), until what arrives is the record as named.
CREATE TABLE IF NOT EXISTS record_ask (
    cve TEXT PRIMARY KEY,
    updated REAL,  -- the latest naming's dateUpdated; NULL: asked with no naming
    at REAL,       -- when the log answer of that naming was received
    failed INTEGER NOT NULL DEFAULT 0  -- answers since that were a 404 or could not be read
);
-- When the Processor started on an empty store: a start takes nothing dated before that day.
CREATE TABLE IF NOT EXISTS began (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at REAL NOT NULL
);
-- Where the cut was when what is kept of the CVEs from before it was last looked through: the cut moves back behind
-- the program for past days, and the facts kept of a day that opens start their Incidents once.
CREATE TABLE IF NOT EXISTS opened (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    cut REAL NOT NULL
);
-- What a Source says about a CVE that is a fact and no Mention, as last read, whichever Incident holds the CVE:
-- "kev", the row of the catalog of attacked CVEs (every row, so that a CVE listed long ago is known as attacked when
-- an Incident takes hold of it); "nvd", NVD's row with its scores (of a CVE that is held, or one published before the
-- start); a distribution's Source by its name, what it says of the CVE's packages (only of a CVE that is held);
-- GitHub's advisories by the Source's name, what each advisory naming the CVE says of it.
CREATE TABLE IF NOT EXISTS fact (
    cve TEXT NOT NULL,
    source TEXT NOT NULL,
    hash BLOB NOT NULL,
    facts TEXT NOT NULL,  -- JSON, as the reader gives it
    seen REAL,  -- when its Source last named the CVE, if a fact of a CVE nobody holds goes by it (GitHub's advisories)
    PRIMARY KEY (cve, source)
) WITHOUT ROWID;
-- What a facts Source's file states of itself, as last read: once for the Source, never in a CVE's facts, where it
-- would change every row each day.
CREATE TABLE IF NOT EXISTS fact_file (
    source TEXT PRIMARY KEY,
    stated TEXT NOT NULL  -- JSON, as the reader gives it
) WITHOUT ROWID;
-- A distribution's per-CVE lookup: of a held CVE its gate knows, asked at the distribution's signal. `source`: the
-- signal's Source (its facts are kept under that name), or that name and "/once" for the address asked once a lookup.
-- It lives lookup_days from `first`, lookup_more_days more once it has a line.
CREATE TABLE IF NOT EXISTS lookup (
    cve TEXT NOT NULL,
    source TEXT NOT NULL,
    address TEXT NOT NULL,
    first REAL NOT NULL,                 -- its first ask
    lined INTEGER NOT NULL DEFAULT 0,    -- 1: an answer of it had a line
    listed REAL,                         -- the signal's time for it when it was last asked
    asking INTEGER NOT NULL DEFAULT 0,   -- 1: asked now; 2: asked once more after an answer (lookup_again_seconds)
    tries INTEGER NOT NULL DEFAULT 0,    -- unreadable answers of this ask in a row
    read REAL,                           -- when an answer of it was last read (a 200 or a 304; a 404 is none)
    PRIMARY KEY (cve, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS lookup_address ON lookup (address);
-- A notice log's notices (Ubuntu's), each kept while it gives a held CVE a row and otherwise notice_keep_days from its
-- publication: a CVE held later, and a regression notice that names no CVE, are matched against them.
CREATE TABLE IF NOT EXISTS notice (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    published REAL NOT NULL,
    cves TEXT NOT NULL,      -- JSON: the CVEs it names
    packages TEXT NOT NULL   -- JSON: its source packages, a row per release, as given
) WITHOUT ROWID;
-- "Needs a Summary", and why: a line per change, numbered upwards so that the Summarizer keeps its own place in it.
CREATE TABLE IF NOT EXISTS mark (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    incident INTEGER NOT NULL,
    what TEXT NOT NULL
);
-- Which Incidents want an address fetched: a CVE's record, a notice's page. An address nobody wants is asked no more.
CREATE TABLE IF NOT EXISTS want (
    address TEXT NOT NULL,
    incident INTEGER NOT NULL,
    PRIMARY KEY (address, incident)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS want_incident ON want (incident);
-- A page as last read, once per address however many Incidents want it.
CREATE TABLE IF NOT EXISTS page (
    address TEXT PRIMARY KEY,
    hash BLOB NOT NULL,
    text TEXT NOT NULL,
    changed REAL NOT NULL,  -- when the answer that last changed it was received
    landed TEXT,  -- where the asking was led when that was another address (the answer's came_from); NULL: there
    landed_key TEXT,  -- `landing_key(landed)`: one address however it is written; NULL for none, and for a site's root
    -- The time the page states it was published, as it writes it, found in the page as received where its host's
    -- entry says where (`page_published`); NULL: none known. A notice is dated by it (`Linking.by_page`).
    published TEXT
);
-- The addresses a CVE's record cites (its links), each by `url_key`: a notice or an article whose address (or whose
-- page's landing) is one of them is a Mention of the CVE's Incident while an Incident holds the CVE.
CREATE TABLE IF NOT EXISTS record_link (
    target TEXT NOT NULL,
    cve TEXT NOT NULL,
    PRIMARY KEY (target, cve)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS record_link_cve ON record_link (cve);
-- The keys (`url_key`) of a notice's or an article's address and of where its page landed, so that a record that
-- comes later finds the item by an address it cites. A row of an item that is no Mention any more matches nothing.
CREATE TABLE IF NOT EXISTS item_key (
    key TEXT NOT NULL,
    source TEXT NOT NULL,
    item TEXT NOT NULL,
    PRIMARY KEY (key, source, item)
) WITHOUT ROWID;
-- The addresses a kept page's text links, so that a page linking an address is found by the address alone.
CREATE TABLE IF NOT EXISTS page_link (
    target TEXT NOT NULL,
    page TEXT NOT NULL,
    PRIMARY KEY (target, page)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS page_link_page ON page_link (page);
-- Per Source, how many of its answers in a row could not be read. A good answer takes the row away.
CREATE TABLE IF NOT EXISTS unreadable (
    source TEXT PRIMARY KEY,
    count INTEGER NOT NULL
);
-- Per windowed Source, up to where its windows were read without a hole. A readable window that starts past it leaves
-- the span between read by no window: the Fetcher is asked to read again from it (`again`).
CREATE TABLE IF NOT EXISTS read_whole (
    source TEXT PRIMARY KEY,
    read_until REAL NOT NULL,
    moved_by TEXT,    -- the read (`answer.read`) that last moved it
    moved_from REAL,  -- where it stood before that read
    holed TEXT,       -- the read a page of which was not read: no other page of it moves the point
    asked REAL,       -- when a span was last asked for again; NULL: never
    tries INTEGER NOT NULL DEFAULT 0  -- askings since the span was last read
);
-- Per feed: the most entries one answer of it gave, how many the last one worked gave, and how many answers in a row
-- have given none (an answer of the same bytes as the last is not opened and gave what that one gave).
CREATE TABLE IF NOT EXISTS gave (
    source TEXT PRIMARY KEY,
    most INTEGER NOT NULL,
    last INTEGER NOT NULL,
    none INTEGER NOT NULL
);
-- A page the Summarizer named whose first answer since has not been worked yet: asked for until it is (with no
-- Asked address of its own while an Incident tracks it anyway).
CREATE TABLE IF NOT EXISTS named_wait (
    address TEXT PRIMARY KEY,
    at REAL NOT NULL,  -- when the naming was read
    until REAL         -- the end of its asking as a named page, once that began; NULL while it is tracked
);
-- Read by the Summarizer: a named page has had its answer. `at`: when that answer was received, or when the naming
-- was read for a page that was kept already; `text`: 1 when a page text is kept for it (in `page`). It goes, and a
-- page kept only because it was named with it, keep_days after `at`.
CREATE TABLE IF NOT EXISTS named_answer (
    address TEXT PRIMARY KEY,
    at REAL NOT NULL,
    text INTEGER NOT NULL
);
-- Each Incident dropped, and why: "aged" (keep_days old), "ended" (called none, its tracking over), "placed again"
-- (its items placed anew), "merged" (it went into another). The Publisher deletes the page of one that did not age
-- out; kept `page_days`, the life of a page it may delete.
CREATE TABLE IF NOT EXISTS dropped (
    address TEXT NOT NULL,
    first_seen REAL NOT NULL,
    why TEXT NOT NULL,
    at REAL NOT NULL,
    PRIMARY KEY (address, first_seen)
) WITHOUT ROWID;
-- An Incident's address that went into another Incident.
CREATE TABLE IF NOT EXISTS moved (
    address TEXT PRIMARY KEY,
    incident INTEGER NOT NULL,  -- where it went
    at REAL NOT NULL
);
-- What a Source's received body holds: {an entry's id: what it says, a short digest}, packed (`states.packed`); NULL:
-- its entries cannot be read. By the body's hash, as `worked`: a body's row number is used again after a delete. What
-- is kept of a Source's answers is told by it (`keep_states`); it goes with its bodies.
CREATE TABLE IF NOT EXISTS entries (
    source TEXT NOT NULL,
    sha256 BLOB NOT NULL,
    entries BLOB,
    PRIMARY KEY (source, sha256)
) WITHOUT ROWID;
-- A kept answer of a Source that stands for later answers that went (`states.going`): the time of the latest of them,
-- as the store writes it, by which it is aged. By the answer: the `entries` row is a body's, which answers of other
-- addresses and repeats share. No row: the answer's own time (a store kept before this table, too).
CREATE TABLE IF NOT EXISTS stood (
    answer INTEGER PRIMARY KEY,
    at TEXT NOT NULL
);
-- FIRST's EPSS files: the newest epss_history_days, each as received, by the score date its first line writes. A
-- day's file is compared with the day before's when its day is later than every one kept.
CREATE TABLE IF NOT EXISTS epss_snapshot (
    score_date TEXT PRIMARY KEY,
    model_version TEXT,
    body BLOB
);
-- Each day compared: its movers each way (NULL: no day before to compare with), its risers, and why it has none
-- (NULL, or "first", "gap", "model", "mass"). Never pruned.
CREATE TABLE IF NOT EXISTS epss_day (
    score_date TEXT PRIMARY KEY,
    model_version TEXT,
    up INTEGER,
    down INTEGER,
    risers INTEGER,
    no_rise TEXT
);
-- Every CVE that rose on a day compared, held or not: its scores as the two files write them, the day before's date,
-- and whether the kept catalog of attacked CVEs listed it and an Incident held it then. Never pruned.
CREATE TABLE IF NOT EXISTS epss_riser (
    score_date TEXT,
    cve TEXT,
    was TEXT,
    now TEXT,
    was_date TEXT,
    in_kev INTEGER,
    held INTEGER,
    PRIMARY KEY (score_date, cve)
);
"""


class Tables:
    def __init__(self, store, keep, table=None, hours=24, dropped=None, told=None, carried=()):
        """`keep`: keep_days in seconds, how far before the item that started it an Incident's Published time lies.
        `table`: the distributions' release table (`distros.load`); `hours`: notice_hours. `told`: what the Brief's
        text, the list of Mentions, the lead, the points and the attention are made with, all together
        (`mentions.Told`: the Sources' kinds, the hand-kept CNAs, the news hosts, the settings' numbers); told none (a
        test or a tool opening the tables by hand), none is written. `carried`: the facts Sources whose change marks
        the Incident `fact` (a reader of `readers.MARKED`: those the document carries, and GitHub's advisories)."""
        self.store, self.db, self.keep = store, store.db, keep
        self.table, self.hours, self.told, self.carried = table or {}, hours, told, set(carried)
        # The distributions: the Sources the release table names. What they say of a CVE makes the distribution rows.
        self.distributions = {source for entry in self.table.values() for source in entry["sources"]}
        self.dropped_for = dropped  # page_days in seconds: how long a `dropped` row is kept (None: for good)
        self.today = ""  # the ISO day the distribution rows are made for, set by the loop at each step ("": no cut)
        self.started = 0  # how many Incidents were started, for the log
        self.begun = set()  # the Incidents started in this write transaction: their first Mentions come with `started`
        # The Incidents marked, and those whose scores changed, in this write transaction: one whose scores changed
        # and that got no other mark gets "score" at the commit (any mark wakes a reader alike).
        self.marked, self.rescored = set(), set()
        # The Incidents whose Brief text or list of Mentions may have changed in this write transaction: written again
        # at the commit.
        self.reworded = set()
        self.db.executescript(SCHEMA)

        def rescored():  # every Incident's scores written
            for incident in self.column("SELECT id FROM incident ORDER BY id"):
                self.rescore(incident)

        # Columns a store from before lacks, one call each, in this order (`added`: a commit each, with what is done
        # with the column); the index the landing keys need comes right after their column.
        # A store whose records were kept before the whole record was: the column is added, and the records' last
        # bodies are forgotten as worked, so that the next answer of each is opened even when its bytes are the same.
        # One commit: a stop between the two would leave the bodies worked for good.
        self.added("record", "whole", "TEXT",
                   lambda: self.db.execute("DELETE FROM worked WHERE address LIKE ?", (RECORDS + "%",)))
        # A store made before pages kept where they landed, and before records' links were kept by address: the column
        # is added, and the links of the records kept are written.
        # Before the scores' column: writing an Incident's scores reads `distro`. Its rows are made by the day's pass
        # (`distro_incidents`), the first after a start.
        self.added("incident", "distro", "TEXT NOT NULL DEFAULT '{}'")
        # A store made before the scores were written: the column is added and every Incident's written, in one commit.
        self.added("incident", "scores", "TEXT NOT NULL DEFAULT '{\"cves\": []}'", rescored)
        self.added("fact", "seen", "REAL")  # before GitHub's advisories
        self.added("lookup", "read", "REAL")
        self.added("page", "landed", "TEXT")
        # One commit: the column and the keys of the landings kept.
        self.added("page", "landed_key", "TEXT", lambda: self.db.executemany(
            "UPDATE page SET landed_key = ? WHERE address = ?", [
                (landing_key(landed), address)
                for address, landed in self.db.execute("SELECT address, landed FROM page WHERE landed IS NOT NULL")]))
        self.db.execute("CREATE INDEX IF NOT EXISTS page_landed_key ON page (landed_key)")
        # A store made before a date written as a day alone was kept as one: the columns are added. What it kept of
        # such a date before (the time the entry was first seen) stays as it is: nothing says which they were.
        self.added("mention", "day", "INTEGER NOT NULL DEFAULT 0")
        self.added("incident", "origin_day", "INTEGER NOT NULL DEFAULT 0")
        self.added("incident", "published_day", "INTEGER NOT NULL DEFAULT 0")
        # A store made before a page kept the time it states it was published: known when the page is next opened.
        self.added("page", "published", "TEXT")
        if not self.one("SELECT 1 FROM record_link LIMIT 1") and self.one("SELECT 1 FROM record LIMIT 1"):
            with self.writing():
                for cve, facts in self.db.execute("SELECT cve, facts FROM record").fetchall():
                    self.link_record(cve, json.loads(facts).get("links") or ())
        # A store whose pages came before their links were kept, or whose start that made the table stopped before
        # filling it.
        if not self.one("SELECT 1 FROM page_link LIMIT 1") and self.one("SELECT 1 FROM page LIMIT 1"):
            with self.writing():
                for address, text in self.db.execute("SELECT address, text FROM page").fetchall():
                    self.link_page(address, text)
        # A store made before the Brief's text, the list of Mentions, the lead, the points or the attention was
        # written: each column is added. And at every start, told what they are made with, every Incident's five are
        # made again, in one commit: an old store is filled, and a Source whose kind (or a hand-kept list, or a weight)
        # was changed in the settings speaks, or does not, by it. No mark: a mark is a look by the Summarizer. Last:
        # what they are made of is as the steps above leave it (the kept pages' landing keys).
        present = columns(self.db, "incident")
        unwritten = [(column, kind) for column, kind in (("brief", "TEXT"), ("mentions", "TEXT"), ("lead", "TEXT"),
                                                         ("points", "INTEGER"), ("attention", "REAL"))
                     if column not in present]
        if unwritten or self.told is not None:
            with self.writing():
                for column, kind in unwritten:
                    self.db.execute(f"ALTER TABLE incident ADD COLUMN {column} {kind}")
                if self.told is not None:
                    self.reworded |= set(self.column("SELECT id FROM incident"))

    def added(self, table, column, kind, then=None):
        """A column a store from before lacks is added, in a commit of its own; `then`: what is done with it, in the
        same commit."""
        if column not in columns(self.db, table):
            with self.writing():
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
                if then:
                    then()

    @contextmanager
    def writing(self):
        """One short write transaction: all of it or nothing."""
        with writing(self.db):
            self.begun, self.marked, self.rescored, self.reworded = set(), set(), set(), set()
            yield
            # Last, when everything the text and the list are made of is as the transaction leaves it. One dropped or
            # merged since has no row to write; None: a record kept of a CVE no Incident holds.
            for incident in sorted((self.reworded | self.begun) - {None}):
                text, (made, led) = (None, (None, None)) if self.told is None else (
                    brief.text(self.db, incident, self.told.kinds),
                    mentions.stored(self.db, incident, self.told.kinds, self.told.cnas, self.told.news_hosts))
                written = (text, made, led, *mentions.stamps(made, self.told and self.told.numbers))
                self.db.execute("UPDATE incident SET brief = ?, mentions = ?, lead = ?, points = ?, attention = ?"
                                " WHERE id = ? AND (brief IS NOT ? OR mentions IS NOT ? OR lead IS NOT ?"
                                " OR points IS NOT ? OR attention IS NOT ?)", (*written, incident, *written))
            for incident in sorted(self.rescored - self.marked):
                if self.one("SELECT 1 FROM incident WHERE id = ?", incident):  # not one dropped or merged since
                    self.mark(incident, "score")

    def one(self, sql, *values):
        row = self.db.execute(sql, values).fetchone()
        return row and row[0]

    def column(self, sql, *values):
        return [row[0] for row in self.db.execute(sql, values)]

    # The Fetcher's store, read.

    def next_answer(self):
        """The first stored answer after the position, or None."""
        return self.db.execute("SELECT * FROM answer WHERE id > ? ORDER BY id LIMIT 1",
                               (self.one("SELECT answer FROM position WHERE part = ?", PROCESSOR) or 0,)).fetchone()

    def body_hash(self, body):
        return self.one("SELECT sha256 FROM body WHERE id = ?", body)

    def body(self, body):
        return body_bytes(self.db, body)

    def markdown(self, markdown):
        return self.one("SELECT text FROM markdown WHERE id = ?", markdown)

    def copy_of(self, answer):
        """An answer's Markdown copy and why it has none, as its row holds them."""
        markdown, unconverted = self.db.execute("SELECT markdown, unconverted FROM answer WHERE id = ?",
                                                (answer,)).fetchone()
        return {"markdown": markdown, "unconverted": unconverted}

    # The Fetcher's store, kept small: what is worked and no longer needed goes, by the store's own deleting (a
    # body and a Markdown with the last answer that has them). Always inside the transaction that made it needless.

    def delete(self, which, *values):
        ids = self.column(f"SELECT id FROM answer WHERE {which}", *values)
        for id in ids:
            self.store.remove_answer(id)
        self.db.executemany("DELETE FROM stood WHERE answer = ?", [(id,) for id in ids])  # its time goes with it
        return len(ids)

    def keep_latest(self, source, address, answer, kept=None, itself=False):
        """Of one address only the latest answer is kept: those before this one go. A 304 keeps the last good answer too
        (`kept`, its row): the Fetcher asks "changed since?" with what that answer gave. `itself`: this one goes too
        (an unreadable 200 of an address whose last good answer gives that question), and the 304s stored after it up
        to the next 200 with a body: each answered its validator, and says nothing. Returns how many such 304s went."""
        self.delete(f"source IS ? AND address = ? AND id {'<=' if itself else '<'} ? AND id IS NOT ?", source, address,
                    answer, kept)
        gone = self.unchanged_after(source, address, answer) if itself else 0
        self.unkept(source)  # a Source whose form turned: the entries of its answers gone
        return gone

    def unkept(self, source):
        """What no kept answer of the Source has goes from `entries`, with its bodies."""
        self.db.execute("DELETE FROM entries WHERE source = ? AND sha256 NOT IN (SELECT body.sha256 FROM answer"
                        " JOIN body ON body.id = answer.body WHERE answer.source = ?)", (source, source))

    def unchanged_after(self, source, address, answer):
        """The 304s stored after an unreadable answer up to the next 200 with a body go: each answered its validator, and
        says nothing. Returns how many went."""
        return self.delete(
            "source IS ? AND address = ? AND id > ? AND status = 304 AND id < coalesce((SELECT min(id) FROM answer"
            " WHERE source IS ? AND address = ? AND id > ? AND status = 200 AND body IS NOT NULL), id + 1)",
            source, address, answer, source, address, answer)

    def entries_unkept(self, source, address, answer):
        """Of an address's good answers up to this one, those whose body's entries are not kept (`entries`): (the
        answer's row, its body's row, its body's hash), the oldest first."""
        return self.db.execute(
            "SELECT answer.id, answer.body, body.sha256 FROM answer JOIN body ON body.id = answer.body"
            " WHERE answer.source = ? AND answer.address = ? AND answer.id <= ? AND answer.status = 200"
            " AND answer.failure IS NULL AND NOT EXISTS (SELECT 1 FROM entries WHERE entries.source = answer.source"
            " AND entries.sha256 = body.sha256) ORDER BY answer.id", (source, address, answer)).fetchall()

    def tracked(self, source, address, answer):
        """Whether a kept answer of this address before this one is kept by what its body holds (`entries`): the form
        of a facts Source as last read, for an answer of it not read."""
        return self.one("SELECT 1 FROM answer JOIN body ON body.id = answer.body JOIN entries ON entries.source ="
                        " answer.source AND entries.sha256 = body.sha256 WHERE answer.source = ? AND answer.address = ?"
                        " AND answer.id < ? LIMIT 1", source, address, answer) is not None

    def keep_entries(self, source, sha256, held):
        """What a Source's body holds, {an entry's id: what it says}; None: its entries cannot be read."""
        self.db.execute("INSERT OR REPLACE INTO entries (source, sha256, entries) VALUES (?, ?, ?)",
                        (source, sha256, None if held is None else states.packed(held)))

    def keep_states(self, source, address, answer, since, itself=False, kept=None, seen=False):
        """What is kept of one address of a Source, up to this answer: the latest state of every entry seen within
        keep_days, by what each body holds (`entries`, `states.going`). The newest stays, and the last answer whose
        entries were read: an answer that failed, "not changed", or one whose entries cannot be read holds nothing and
        takes nothing away. Received before `since` (a time as the store writes it), any other goes: by its own time,
        or by that of the latest answer that went for it (`stood`, so that an entry stays keep_days after it was last
        seen; an answer may so stay for one entry while its others are older). `itself`: an unreadable 200 of an
        address whose last good answer gives the "changed since?" goes, with the 304s after it (`unchanged_after`),
        and nothing before it. `kept`: that last good answer (`keep_latest`) stays too, also when its entries cannot
        be read: a 304 stands for it. `seen`: this answer is such a 304, a sight of what that one holds, and its time
        is that one's. Returns how many such 304s went."""
        gone = 0
        if itself:
            self.delete("id = ?", answer)
            gone = self.unchanged_after(source, address, answer)
        else:
            # Each answer's time: its own, or that of the latest answer it stands for (`stood`).
            rows = self.db.execute(
                "SELECT answer.id, max(answer.answered_at, coalesce(stood.at, '')), CASE WHEN answer.status = 200"
                " AND answer.failure IS NULL THEN entries.entries END FROM answer LEFT JOIN stood ON stood.answer ="
                " answer.id LEFT JOIN body ON body.id = answer.body LEFT JOIN entries ON entries.source = answer.source"
                " AND entries.sha256 = body.sha256 WHERE answer.source = ? AND answer.address = ? AND answer.id <= ?"
                " ORDER BY answer.id", (source, address, answer)).fetchall()
            read = [id for id, _, held in rows if held is not None]
            stays = {rows[-1][0], *read[-1:], kept} if rows else set()
            aged = {id for id, at, _ in rows if at < since and id not in stays}
            chain = [(id, {} if held is None else states.unpacked(held)) for id, _, held in rows if id not in aged]
            when = {id: at for id, at, _ in rows if id not in aged}
            if seen and kept in when:
                when[kept] = max(when[kept], rows[-1][1])
            went = sorted(aged) + states.going(chain, stays, when)
            self.db.executemany("INSERT INTO stood (answer, at) VALUES (?, ?) ON CONFLICT (answer) DO UPDATE"
                                " SET at = excluded.at", [(id, when[id]) for id, before, _ in rows
                                                          if id in when and id not in went and when[id] > before])
            for id in went:
                self.delete("id = ?", id)
            if not went:
                return 0
        self.unkept(source)
        return gone

    def last_good(self, source, address, before):
        """(its row, its body) of an address's last good answer with a body before this one, or (None, None)."""
        row = self.db.execute("SELECT id, body FROM answer WHERE source IS ? AND address = ? AND id < ? AND status = 200"
                              " AND body IS NOT NULL ORDER BY id DESC LIMIT 1", (source, address, before)).fetchone()
        return (row[0], row[1]) if row else (None, None)

    def keep_since(self, source, answer, since):
        """Of a Source asked "since a time" every answer is a slice no later one replaces: those received before
        `since` (a time as the store writes it) go, up to this answer."""
        self.delete("source = ? AND id <= ? AND answered_at < ?", source, answer, since)

    def keep_chain(self, source, answer, overlap):
        """Of a Source asked the same span at every read (a day's worth every minute), the answers are kept as a
        chain and not as every read's copy: of its reads that got every page (`whole`, the Fetcher's lines) and are
        worked to their end (up to `answer`), the newest always, and of the older ones those without which the kept
        ones would no longer overlap by `overlap`. So the middle one of the newest three goes while the two around
        it overlap that far (never more than half of the narrower of them: a span that held too much is asked
        narrower) and reach back as far as it does. What is listed within `overlap` of when it was made is then in
        a kept answer. A read that failed is no link, and stays as any answer does."""
        # A read's line goes with its answers (those that went by their age, and those thinned here).
        self.db.execute("DELETE FROM whole WHERE source = ? AND NOT EXISTS (SELECT 1 FROM answer WHERE id = whole.last)",
                        (source,))
        while True:
            newest = self.db.execute("SELECT read, since, until FROM whole WHERE source = ? AND last <= ?"
                                     " ORDER BY until DESC, last DESC LIMIT 3", (source, answer)).fetchall()
            if len(newest) < 3:
                return
            (_, late, late_end), (middle, start, _), (_, early, early_end) = newest
            if start < early or early_end - min(overlap, (late_end - late) / 2, (early_end - early) / 2) < late:
                return
            self.delete("source = ? AND read = ?", source, middle)
            self.db.execute("DELETE FROM whole WHERE source = ? AND read = ?", (source, middle))

    def unanswer(self, address, answer=None):
        """An address asked no more keeps no answer: those worked go (up to `answer`, or to where the Processor is).
        One that is still to be worked stays until it is."""
        if answer is None:
            answer = self.one("SELECT answer FROM position WHERE part = ?", PROCESSOR) or 0
        self.delete("source IS NULL AND address = ? AND id <= ?", address, answer)

    # Where the Processor is.

    def move(self, answer, part=PROCESSOR):
        self.db.execute("INSERT INTO position (part, answer) VALUES (?, ?) ON CONFLICT (part) DO UPDATE SET"
                        " answer = excluded.answer", (part, answer))

    def summaries(self):
        """What the Summarizer wrote since the last row read, in its order: (the row's number, the Incident's
        address, whether its Summary says it is an Incident, its Summary's one product, the address of the Incident
        its Summary says tells the same event or None). The Summarizer makes that table and writes it, a row per
        Incident address with a number that rises at every write; the Processor only reads it, and while there is none
        there is nothing to read. A table made before `same_as` was has no such column: it names none."""
        present = columns(self.db, "summary")
        if not present:
            return []
        return [tuple(row) for row in self.db.execute(
            "SELECT n, address, incident, product, " + ("same_as" if "same_as" in present else "NULL")
            + " FROM summary WHERE n > ? ORDER BY n",
            (self.one("SELECT answer FROM position WHERE part = ?", SUMMARY) or 0,))]

    def given_up(self):
        """The Incidents off the Board whose Summary the Summarizer gave up for good with no answer read yet: they go up
        with their source's own text. Its failure table is read as arriving data; while there is none there is nothing
        to read."""
        if not has_table(self.db, "summary_failure"):
            return []
        return [id for id, in self.db.execute("SELECT i.id FROM incident AS i JOIN summary_failure AS f ON f.address ="
                                              " i.address WHERE f.final AND i.said IS NULL AND NOT i.shown")]

    def judgments(self):
        """What the Summarizer judged notice items to be since the last row read, in its order: (the row's number,
        the Source, the item, "advisory" or "discussion"). The Summarizer makes that table and writes it; the Processor
        only reads it, and while there is none there is nothing to read."""
        if not has_table(self.db, "mention_kind"):
            return []
        return [tuple(row) for row in self.db.execute(
            "SELECT n, source, item, kind FROM mention_kind WHERE n > ? ORDER BY n",
            (self.one("SELECT answer FROM position WHERE part = ?", JUDGED) or 0,))]

    def discussion(self, source, item):
        """Whether the Summarizer judged the item a discussion, whether or not its row was read as a request yet."""
        return has_table(self.db, "mention_kind") and bool(
            self.one("SELECT 1 FROM mention_kind WHERE source = ? AND item = ? AND kind = 'discussion'", source, item))

    def named(self):
        """The pages the Summarizer named since the last line read, in its order: (the line's number, the address).
        The Summarizer makes that table and writes it; the Processor only reads it, and while there is none there is
        nothing to read."""
        if not has_table(self.db, "named_page"):
            return []
        return [tuple(row) for row in self.db.execute(
            "SELECT n, address FROM named_page WHERE n > ? ORDER BY n",
            (self.one("SELECT answer FROM position WHERE part = ?", NAMED) or 0,))]

    def reopen(self, address):
        """The address's next answer is opened even when its bytes are those worked last."""
        self.db.execute("DELETE FROM worked WHERE address = ?", (address,))

    def last_worked(self, address):
        return self.one("SELECT body FROM worked WHERE address = ?", address)

    def work(self, address, body_hash, at):
        self.db.execute("INSERT INTO worked (address, body, at) VALUES (?, ?, ?) ON CONFLICT (address) DO UPDATE SET"
                        " body = excluded.body, at = excluded.at", (address, body_hash, at))

    def unread(self, source):
        """One more answer in a row of this Source that could not be read. Returns how many that makes."""
        self.db.execute("INSERT INTO unreadable (source, count) VALUES (?, 1) ON CONFLICT (source) DO UPDATE SET"
                        " count = count + 1", (source,))
        return self.one("SELECT count FROM unreadable WHERE source = ?", source)

    def read(self, source):
        """A good answer of this Source: the row of unreadable ones has ended."""
        self.db.execute("DELETE FROM unreadable WHERE source = ?", (source,))

    def read_whole(self, source):
        """A windowed Source's row of where its windows were read without a hole, or None."""
        cursor = self.db.execute("SELECT * FROM read_whole WHERE source = ?", (source,))
        row = cursor.fetchone()
        return row and dict(zip([one[0] for one in cursor.description], row))

    def keep_read_whole(self, row):
        self.db.execute("INSERT OR REPLACE INTO read_whole (source, read_until, moved_by, moved_from, holed,"
                        " asked, tries) VALUES (:source, :read_until, :moved_by, :moved_from, :holed, :asked, :tries)",
                        row)

    def gave(self, source, entries):
        """A good answer of this feed gave this many entries (None: it was not opened, being the same as the last one
        worked). Returns (the most one answer of it gave before this one, how many answers in a row have given none
        with this one, how many had before it)."""
        most, last, none = self.db.execute("SELECT most, last, none FROM gave WHERE source = ?", (source,)).fetchone() or (0, 0, 0)
        entries = last if entries is None else entries
        row = 0 if entries else none + 1
        self.db.execute("INSERT INTO gave (source, most, last, none) VALUES (?, ?, ?, ?) ON CONFLICT (source) DO UPDATE"
                        " SET most = excluded.most, last = excluded.last, none = excluded.none",
                        (source, max(most, entries), entries, row))
        return most, row, none

    def cursor(self, source):
        return self.one("SELECT entry FROM cursor WHERE source = ?", source)

    def reach(self, source, entry):
        self.db.execute("INSERT INTO cursor (source, entry) VALUES (?, ?) ON CONFLICT (source) DO UPDATE SET"
                        " entry = excluded.entry", (source, entry))

    # Items and Mentions.

    def item_hash(self, source, id):
        return self.one("SELECT hash FROM item WHERE source = ? AND id = ?", source, id)

    def keep_item(self, source, id, hash):
        self.db.execute("INSERT INTO item (source, id, hash) VALUES (?, ?, ?) ON CONFLICT (source, id) DO UPDATE SET"
                        " hash = excluded.hash", (source, id, hash))

    def incidents_of_item(self, source, id):
        """[(an Incident the item is a Mention of, whether it is the item's own)]"""
        return [tuple(row) for row in self.db.execute(
            "SELECT incident, own FROM mention WHERE source = ? AND item = ? ORDER BY incident", (source, id))]

    def named_by(self, source, item):
        """The CVEs an item's entry named, as kept with its Mention."""
        kept = self.one("SELECT cves FROM mention WHERE source = ? AND item = ? AND cves IS NOT NULL", source, item)
        return tuple(json.loads(kept)) if kept else ()

    def points_of(self, incident):
        """{(Source, item): points} of the Incident's stories."""
        return {(row[0], row[1]): row[2] for row in self.db.execute(
            "SELECT source, item, points FROM mention WHERE incident = ? AND points IS NOT NULL", (incident,))}

    def incidents_at_item(self, address, sources):
        """The Incidents with a Mention at this address from one of these Sources."""
        marks = ", ".join("?" * len(sources))
        return self.column(f"SELECT DISTINCT incident FROM mention WHERE address = ? AND source IN ({marks})"
                           " ORDER BY incident", address, *sources) if sources else []

    def incidents_mentioning(self, address, but=None):
        """The Incidents that have a Mention at this address; `but`: (Source, item) whose own Mentions are left out."""
        if but:
            return self.column("SELECT DISTINCT incident FROM mention WHERE address = ? AND NOT (source = ? AND item = ?)"
                               " ORDER BY incident", address, *but)
        return self.column("SELECT DISTINCT incident FROM mention WHERE address = ? ORDER BY incident", address)

    def items(self, sql, *values):
        """Rows of Mentions as kept, the own date fourth and whether it is a day alone last: without that last, and
        such a date a `readers.Day` again, so that an item placed again from what is kept is still a day alone."""
        return [(*row[:3], readers.Day(row[3]) if row[-1] else row[3], *row[4:-1]) for row in self.db.execute(sql, values)]

    def items_at(self, address):
        """The items whose address this is: (Source, id, title, own date, text), each once."""
        return self.items("SELECT DISTINCT source, item, title, date, text, day FROM mention WHERE address = ?"
                          " ORDER BY 1, 2", address)

    def items_of(self, incident):
        """The items that are Mentions of the Incident: (Source, id, title, own date, text, address)."""
        return self.items("SELECT source, item, title, date, text, address, day FROM mention WHERE incident = ?"
                          " ORDER BY 1, 2", incident)

    def mentions_of(self, incident):
        """The Incident's Mentions, its own items last: (Source, id, title, own date, text, address, whether own)."""
        return self.items("SELECT source, item, title, date, text, address, own, day FROM mention WHERE incident = ?"
                          " ORDER BY own, 1, 2", incident)

    def own_of(self, incident):
        """The Sources of the Incident's own items."""
        return self.column("SELECT DISTINCT source FROM mention WHERE incident = ? AND own = 1", incident)

    def is_mention(self, incident, source, item):
        return self.one("SELECT 1 FROM mention WHERE incident = ? AND source = ? AND item = ?",
                        incident, source, item) is not None

    def take_out(self, source, item):
        """The item is nobody's Mention any more, its own Incident's included, and keys nothing. Its hash stays: read
        again as it was, it is a repeat. For `Linking.retire`, which places its own Incident again."""
        self.reworded |= set(self.column("SELECT incident FROM mention WHERE source = ? AND item = ?", source, item))
        self.db.execute("DELETE FROM mention WHERE source = ? AND item = ?", (source, item))
        self.db.execute("DELETE FROM item_key WHERE source = ? AND item = ?", (source, item))

    def unmention(self, incident, source, item, address):
        """An item that is not the Incident's own is its Mention no more; with it goes the wish for its address when
        no other Mention of the Incident has it."""
        if self.db.execute("DELETE FROM mention WHERE incident = ? AND source = ? AND item = ? AND own = 0",
                           (incident, source, item)).rowcount:
            self.mark(incident, "mention")
        self.reworded.add(incident)
        self.db.execute("DELETE FROM want WHERE incident = ? AND address = ? AND NOT EXISTS"
                        " (SELECT 1 FROM mention WHERE incident = ? AND address = ?)", (incident, address, incident, address))
        self.date(incident)

    def mention(self, incident, source, extract, own=False, record=False):
        """Adds or updates the item's Mention of the Incident. One added to an Incident that was there already marks
        it `mention`: whatever joins (an item, a notice, a repository, an article, a record) wakes the Summary's look.
        The Mentions of one started in this transaction come with `started`; and a record (`record`) that is the first
        Mention of its Incident comes with the mark `record`. One that was there whose address, title, date or text
        changed marks it `mention` too: they are in the Incident's document. So does a date that became a day alone
        or stopped being one (the item's own date a `readers.Day`): the document says which."""
        held = "SELECT address, title, date, text, day FROM mention WHERE incident = ? AND source = ? AND item = ?"
        before = self.db.execute(held, (incident, source, extract.id)).fetchone()
        self.reworded.add(incident)
        if (incident not in self.begun
                and not (record and not self.one("SELECT 1 FROM mention WHERE incident = ?", incident))
                and not self.one("SELECT 1 FROM mention WHERE incident = ? AND source = ? AND item = ?",
                                 incident, source, extract.id)):
            self.mark(incident, "mention")
        # A story's points are the story's, in whichever Incident it is a Mention: a new one takes those it has.
        self.db.execute("INSERT INTO mention (incident, source, item, address, title, date, day, text, own, points, cves)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT max(points) FROM mention WHERE source = ? AND item = ?),"
                        " ?) ON CONFLICT (incident, source, item) DO UPDATE SET"
                        " address = excluded.address, title = excluded.title, date = excluded.date, day = excluded.day,"
                        " text = excluded.text, own = max(own, excluded.own), cves = excluded.cves",
                        (incident, source, extract.id, extract.link, extract.title, extract.date,
                         int(isinstance(extract.date, readers.Day)), extract.text, int(own),
                         source, extract.id, json.dumps(list(extract.cves))))
        if (before is not None and incident not in self.begun
                and tuple(before) != tuple(self.db.execute(held, (incident, source, extract.id)).fetchone())):
            self.mark(incident, "mention")
        self.date(incident)

    def points(self, sources, item, points):
        """Writes a story's points on its Mentions, whichever Incidents hold it. Returns how many changed; None when
        nobody holds the story. Fewer than those held change nothing: the two Sources that give them do not agree by
        the minute, and the older count would undo the newer one again and again."""
        marks = ", ".join("?" * len(sources))
        # Each Incident holding the story is marked: its points are in the Incident's document, and in its list.
        for incident, in self.db.execute(f"SELECT DISTINCT incident FROM mention WHERE item = ? AND source IN ({marks})"
                                         " AND (points IS NULL OR points < ?)", (item, *sources, points)).fetchall():
            self.mark(incident, "points")
            self.reworded.add(incident)
        changed = self.db.execute(f"UPDATE mention SET points = ? WHERE item = ? AND source IN ({marks}) AND"
                                  " (points IS NULL OR points < ?)", (points, item, *sources, points)).rowcount
        if changed or self.one(f"SELECT 1 FROM mention WHERE item = ? AND source IN ({marks})", item, *sources):
            return changed
        return None

    # Incidents and their CVEs.

    def incident_of_cve(self, cve):
        return self.one("SELECT incident FROM incident_cve WHERE cve = ?", cve)

    def incident_at(self, address):
        """The Incident that was started as this address."""
        return self.one("SELECT id FROM incident WHERE address = ?", address)

    def start(self, address, first_seen, shown, origin):
        """`origin`: the own date of the item that starts it."""
        self.db.execute("DELETE FROM moved WHERE address = ?", (address,))  # an Incident again: it leads nowhere else
        day = int(isinstance(origin, readers.Day))
        incident = self.db.execute("INSERT INTO incident (address, first_seen, shown, origin, published, origin_day,"
                                   " published_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                   (address, first_seen, int(shown), origin, origin, day, day)).lastrowid
        self.mark(incident, "started")
        self.begun.add(incident)
        self.started += 1
        return incident

    def first_seen(self, incident):
        return self.one("SELECT first_seen FROM incident WHERE id = ?", incident)

    def origin(self, incident):
        """The own date of the item that started the Incident (a `readers.Day` when that was a day alone)."""
        origin, day = self.db.execute("SELECT origin, origin_day FROM incident WHERE id = ?", (incident,)).fetchone()
        return readers.Day(origin) if day else origin

    def date(self, incident):
        """Writes the Incident's Published time again, wherever a Mention of it came, changed or went: the earliest
        own date among its Mentions that lies within keep_days before the item that started it. An older date (the
        record of a CVE of long ago under a new notice) is not its date. And whether that date is a day alone: every
        Mention at it is one (a Mention that states a time at that very moment is a time stated); with no Mention
        at it, the item that started the Incident was."""
        self.db.execute("UPDATE incident SET published = min(origin, coalesce((SELECT min(date) FROM mention WHERE"
                        " mention.incident = incident.id AND date >= incident.origin - ?), origin)) WHERE id = ?",
                        (self.keep, incident))
        self.db.execute("UPDATE incident SET published_day = coalesce((SELECT min(day) FROM mention WHERE"
                        " mention.incident = incident.id AND date = incident.published), origin_day) WHERE id = ?",
                        (incident,))

    def shown(self, incident):
        return bool(self.one("SELECT shown FROM incident WHERE id = ?", incident))

    def show(self, incident):
        # No `board` mark: what shows an Incident (a record, a listing as attacked, a notice's entry) marks it already.
        self.db.execute("UPDATE incident SET shown = 1 WHERE id = ?", (incident,))

    def hide(self, incident):
        """What showed the Incident went (`Linking.retire`): on the Board only if its Summary says so. Marked `board`
        for the Publisher when that takes it off."""
        before = self.one("SELECT board FROM incident WHERE id = ?", incident)
        self.db.execute("UPDATE incident SET shown = 0 WHERE id = ?", (incident,))
        if before != self.one("SELECT board FROM incident WHERE id = ?", incident):
            self.mark(incident, "board")

    def say(self, incident, said):
        """What the Incident's Summary says: whether it is an Incident. When that puts it on the Board or takes it off,
        it is marked `board`, for the Publisher alone (it uploads only what is on the Board)."""
        before = self.one("SELECT board FROM incident WHERE id = ?", incident)
        self.db.execute("UPDATE incident SET said = ? WHERE id = ?", (int(bool(said)), incident))
        if self.one("SELECT board FROM incident WHERE id = ?", incident) != before:
            self.mark(incident, "board")

    def aged(self, before):
        """The Incidents whose Published time is earlier than `before`."""
        return self.column("SELECT id FROM incident WHERE published < ? ORDER BY id", before)

    def called_none(self, now, days, urgent_days):
        """The Incidents whose Summary says they are none, that no machine shows, and whose tracking ended before
        `now` (counted as the ends of their Asked addresses are)."""
        return self.column("SELECT id FROM incident WHERE said = 0 AND NOT shown AND first_seen + 86400 *"
                           " CASE WHEN urgent THEN ? ELSE ? END < ? ORDER BY id", urgent_days, days, now)

    def moved_to(self, address):
        """The Incident an address went into, or None."""
        return self.one("SELECT incident FROM moved WHERE address = ?", address)

    def title(self, address):
        """The English title of the Summarizer's document of the Incident started as `address`, "" when it has none
        (a table the Processor only reads)."""
        if not has_table(self.db, "incident_document"):
            return ""
        return self.one("SELECT json_extract(document, '$.summary.en.title') FROM incident_document WHERE address = ?",
                        address) or ""

    def address(self, incident):
        """What the Incident was started as."""
        return self.one("SELECT address FROM incident WHERE id = ?", incident)

    def hold(self, incident, cve):
        self.db.execute("INSERT INTO incident_cve (cve, incident) VALUES (?, ?)", (cve, incident))
        self.reworded.add(incident)
        self.rescore(incident)
        self.redistro(incident)

    def unhold(self, incident, cve, source, address):
        """The Incident lets go of a CVE: with it go the Mention of the CVE's record and the wish for its address."""
        self.db.execute("DELETE FROM incident_cve WHERE cve = ? AND incident = ?", (cve, incident))
        self.reworded.add(incident)
        self.rescore(incident)
        self.redistro(incident)
        self.db.execute("DELETE FROM mention WHERE incident = ? AND source = ? AND item = ?", (incident, source, cve))
        self.db.execute("DELETE FROM want WHERE incident = ? AND address = ?", (incident, address))
        self.date(incident)

    def set_product(self, cve, product):
        self.db.execute("UPDATE incident_cve SET product = ? WHERE cve = ?", (product, cve))

    def product_of(self, cve):
        return self.one("SELECT product FROM incident_cve WHERE cve = ?", cve)

    def has_product(self, product):
        return self.one("SELECT 1 FROM incident_cve WHERE product = ?", product) is not None

    def respell(self, product, new):
        self.db.execute("UPDATE incident_cve SET product = ? WHERE product = ?", (new, product))

    def kept_products(self):
        """(a held CVE, its Product, the facts of its record, decoded) of each held CVE with a record."""
        return [(cve, product, json.loads(facts)) for cve, product, facts in self.db.execute(
            "SELECT c.cve, c.product, r.facts FROM incident_cve AS c JOIN record AS r ON r.cve = c.cve").fetchall()]

    def record_products(self, name):
        """The record Products held ("vendor:product"; a Summary's name has no colon) whose product name, or vendor and
        product name together, is this folded name. Those with a vendor; only when none of them has the name, the one
        of a record that states no vendor (":product"): such a record is no second vendor's, and its Product is never
        put into a vendor's."""
        found = self.column("SELECT DISTINCT product FROM incident_cve WHERE instr(product, ':') > 0 AND (substr(product,"
                            " instr(product, ':') + 1) = ? OR trim(replace(product, ':', ' ')) = ?) ORDER BY 1", name, name)
        return [product for product in found if not product.startswith(":")] or found

    def groups(self, product):
        """The Incidents that were started as a CVE and hold CVEs of this Product only, each with its record: (the
        Incident, when it was first seen, how many CVEs it holds, the earliest and the latest of their Published
        times) as a `Group`, the earliest published first."""
        return [Group(*row) for row in self.db.execute(
            "SELECT incident.id, incident.first_seen, count(*), min(record.published), max(record.published)"
            " FROM incident JOIN incident_cve ON incident_cve.incident = incident.id"
            " LEFT JOIN record ON record.cve = incident_cve.cve"
            " WHERE incident.id IN (SELECT incident FROM incident_cve WHERE product = ?) AND incident.address LIKE 'CVE-%'"
            " GROUP BY incident.id HAVING count(*) = sum(incident_cve.product IS ?) AND count(*) = count(record.published)"
            " ORDER BY 4, 1", (product, product))]

    def cves_of(self, incident):
        return self.column("SELECT cve FROM incident_cve WHERE incident = ? ORDER BY rowid", incident)

    def level(self, incident):
        """(whether it carries the label "attacked", whether it is urgent by the estimate) as last written."""
        return tuple(self.db.execute("SELECT attacked, urgent FROM incident WHERE id = ?", (incident,)).fetchone())

    def set_level(self, incident, attacked, urgent):
        self.db.execute("UPDATE incident SET attacked = ?, urgent = ? WHERE id = ?", (int(attacked), int(urgent), incident))

    def rescore(self, incident):
        """Writes the Incident's CVSS values again, picked by machine (`pipeline.scores`) from what its CVEs' records
        and NVD give as kept now, the CVEs the catalog lists first. Nothing for no Incident."""
        if incident is None:
            return
        recorded, nvd, listed = {}, {}, set()
        cves = self.cves_of(incident)
        for cve in cves:
            if kept := self.record(cve):
                recorded[cve] = kept.facts["scores"]
            if kept := self.fact(cve, NVD):
                nvd[cve] = kept.facts["scores"]
            if self.fact(cve, KEV):
                listed.add(cve)
        scored = scores.per_cve(cves, recorded, nvd)
        text = json.dumps(scores.shape(*scores.ranked(cves, scored, listed), scored), ensure_ascii=False, sort_keys=True)
        if text != self.one("SELECT scores FROM incident WHERE id = ?", incident):
            self.db.execute("UPDATE incident SET scores = ? WHERE id = ?", (text, incident))
            self.rescored.add(incident)  # a reader of the values is woken by the marks alone: see `writing`
            self.redistro(incident)  # its rows follow that order (`distro_text`)

    def redistro(self, incident):
        """Writes the Incident's distribution rows again (`distro_text`); a change marks it `distro`. Nothing for no
        Incident."""
        if incident is None:
            return
        text = self.distro_text(incident)
        if text != self.one("SELECT distro FROM incident WHERE id = ?", incident):
            self.db.execute("UPDATE incident SET distro = ? WHERE id = ?", (text, incident))
            self.mark(incident, "distro")

    def distro_text(self, incident):
        """The Incident's distribution rows and credits (`distros.rows`, `distros.credits`) as stored, made from what the
        distributions say of its CVEs as kept now, the reads of their lookups and `today`. The CVEs in the Incident's
        order by machine (`incident.scores`: listed as attacked first, then by CVSS), as the Publisher read them from
        the document."""
        held = self.cves_of(incident)
        ranked = json.loads(self.one("SELECT scores FROM incident WHERE id = ?", incident) or "{}").get("cves") or []
        cves = [cve for cve in ranked if cve in held] + [cve for cve in held if cve not in ranked]
        said, reads = {}, {}
        for cve, source, facts in self.db.execute("SELECT cve, source, facts FROM fact WHERE cve IN"
                                                  " (SELECT value FROM json_each(?))", (json.dumps(cves),)):
            if source in self.distributions:
                said.setdefault(cve, {})[source] = json.loads(facts)
        for cve, source, read in self.db.execute("SELECT cve, source, read FROM lookup WHERE read IS NOT NULL AND cve IN"
                                                 " (SELECT value FROM json_each(?))", (json.dumps(cves),)):
            reads.setdefault(cve, {})[source] = read
        rows = distros.rows({cve: said[cve] for cve in cves if cve in said}, self.table, self.today, reads,
                            self.hours)
        made = {"distro_rows": rows, "distro_credits": distros.credits(rows, self.table)} if rows else {}
        return json.dumps(made, ensure_ascii=False, sort_keys=True)

    def distro_incidents(self):
        """Every Incident whose CVEs a distribution speaks of, or that shows rows: those the day's pass makes again (a
        release whose end came drops its rows), and the first after a start (a release table edited by hand)."""
        return self.column("SELECT DISTINCT incident FROM incident_cve JOIN fact USING (cve) WHERE source IN"
                           " (SELECT value FROM json_each(?)) UNION SELECT id FROM incident WHERE distro != '{}' ORDER BY 1",
                           json.dumps(sorted(self.distributions)))

    def mark(self, incident, what):
        self.db.execute("INSERT INTO mark (incident, what) VALUES (?, ?)", (incident, what))
        if what not in FOR_PUBLISHER:  # the Summarizer reads none of those: they stand for no change it reads
            self.marked.add(incident)

    def gone(self, incident, why, at):
        """Keeps why the Incident goes (the `dropped` table), and forgets those older than `page_days`."""
        self.db.execute("INSERT OR REPLACE INTO dropped (address, first_seen, why, at) SELECT address, first_seen, ?, ?"
                        " FROM incident WHERE id = ?", (why, at, incident))
        if self.dropped_for is not None:
            self.db.execute("DELETE FROM dropped WHERE at < ?", (at - self.dropped_for,))

    def drop(self, incident, why, at):
        """The Incident and everything of it. Its items are forgotten too: one that is collected again is new."""
        self.gone(incident, why, at)
        self.db.execute("DELETE FROM item WHERE (source, id) IN (SELECT source, item FROM mention WHERE incident = ?)"
                        " AND NOT EXISTS (SELECT 1 FROM mention other WHERE other.source = item.source"
                        " AND other.item = item.id AND other.incident != ?)", (incident, incident))
        self.db.execute("DELETE FROM item_key WHERE (source, item) IN (SELECT source, item FROM mention WHERE incident = ?)"
                        " AND NOT EXISTS (SELECT 1 FROM mention other WHERE other.source = item_key.source"
                        " AND other.item = item_key.item AND other.incident != ?)", (incident, incident))
        for table in ("mention", "incident_cve", "mark", "want", "moved"):  # an address that led to it leads nowhere
            self.db.execute(f"DELETE FROM {table} WHERE incident = ?", (incident,))
        self.db.execute("DELETE FROM incident WHERE id = ?", (incident,))

    def merge(self, gone, into, at):
        """An Incident goes into another: what it had and held is the other's, and its address leads there."""
        self.gone(gone, "merged", at)
        self.db.execute("UPDATE incident_cve SET incident = ? WHERE incident = ?", (into, gone))
        self.db.execute("UPDATE incident SET shown = 1 WHERE id = ? AND (SELECT shown FROM incident WHERE id = ?) = 1",
                        (into, gone))
        self.db.execute("INSERT OR IGNORE INTO mention (incident, source, item, address, title, date, day, text, points,"
                        " cves) SELECT ?, source, item, address, title, date, day, text, points, cves FROM mention"
                        " WHERE incident = ?", (into, gone))
        self.db.execute("INSERT OR IGNORE INTO want (incident, address) SELECT ?, address FROM want WHERE incident = ?",
                        (into, gone))
        for table in ("mention", "want", "mark"):
            self.db.execute(f"DELETE FROM {table} WHERE incident = ?", (gone,))
        # One its Summary called an Incident stays on the Board where it goes, until the other's own Summary is read.
        self.db.execute("UPDATE incident SET said = 1 WHERE id = ? AND (SELECT said FROM incident WHERE id = ?) = 1",
                        (into, gone))
        self.db.execute("UPDATE moved SET incident = ? WHERE incident = ?", (into, gone))
        # Or replace: an address can be started again after the Incident it went into was dropped, and move again.
        self.db.execute("INSERT OR REPLACE INTO moved (address, incident, at) SELECT address, ?, ? FROM incident WHERE id = ?",
                        (into, at, gone))
        self.db.execute("DELETE FROM incident WHERE id = ?", (gone,))
        self.reworded.add(into)
        self.date(into)
        self.rescore(into)
        self.redistro(into)

    # A CVE's record and a page, as last read.

    def record(self, cve):
        """A CVE's record as last read (`Kept`: its hash, its facts), or None."""
        row = self.db.execute("SELECT hash, facts FROM record WHERE cve = ?", (cve,)).fetchone()
        return row and Kept(*row)

    def keep_record(self, cve, hash, published, facts, updated, whole, links=()):
        self.link_record(cve, links)
        self.db.execute("INSERT INTO record (cve, hash, published, facts, updated, whole) VALUES (?, ?, ?, ?, ?, ?)"
                        " ON CONFLICT (cve) DO UPDATE SET hash = excluded.hash, published = excluded.published,"
                        " facts = excluded.facts, updated = excluded.updated, whole = excluded.whole",
                        (cve, hash, published, facts, updated, whole))
        self.reworded.add(self.incident_of_cve(cve))
        self.rescore(self.incident_of_cve(cve))

    def link_record(self, cve, links):
        self.db.execute("DELETE FROM record_link WHERE cve = ?", (cve,))
        self.db.executemany("INSERT OR IGNORE INTO record_link (target, cve) VALUES (?, ?)",
                            ((url_key(link), cve) for link in links))

    def citing(self, key):
        """The CVEs whose records cite the address of this key."""
        return self.column("SELECT cve FROM record_link WHERE target = ? ORDER BY cve", key)

    def key_item(self, keys, source, item):
        self.db.executemany("INSERT OR IGNORE INTO item_key (key, source, item) VALUES (?, ?, ?)",
                            ((key, source, item) for key in keys))

    def items_keyed(self, key):
        """The items at the address of this key, or whose page landed there: (Source, id, title, own date, text,
        address), each once."""
        return self.items("SELECT DISTINCT m.source, m.item, m.title, m.date, m.text, m.address, m.day FROM item_key k"
                          " JOIN mention m ON m.source = k.source AND m.item = k.item WHERE k.key = ? ORDER BY 1, 2", key)

    def record_whole(self, cve, whole=None):
        """The whole record (JSON) as last received, or None for a record kept before it was kept; given one, it is
        written (a repeat of the facts may carry other bytes). This is how a Summary reads it back."""
        if whole is not None:
            self.db.execute("UPDATE record SET whole = ? WHERE cve = ?", (whole, cve))
            self.reworded.add(self.incident_of_cve(cve))
        return self.one("SELECT whole FROM record WHERE cve = ?", cve)

    def unwhole(self):
        """The held CVEs whose kept record has no whole record: kept by a Processor from before it was kept."""
        return self.column("SELECT cve FROM record WHERE whole IS NULL AND cve IN (SELECT cve FROM incident_cve) ORDER BY cve")

    def record_updated(self, cve, updated=None):
        """The kept record's own dateUpdated; given one, it is written (a repeat of the facts may carry a new one)."""
        if updated is not None:
            self.db.execute("UPDATE record SET updated = ? WHERE cve = ?", (updated, cve))
        return self.one("SELECT updated FROM record WHERE cve = ?", cve)

    def record_ask(self, cve):
        """(the naming's dateUpdated, when its log answer came, failed answers since) of a record asked for, or None."""
        return self.db.execute("SELECT updated, at, failed FROM record_ask WHERE cve = ?", (cve,)).fetchone()

    def ask_record(self, cve, updated, at):
        """Asked for, by a naming (`updated`, `at`) or with none: a naming replaces what an earlier one said."""
        self.db.execute("INSERT INTO record_ask (cve, updated, at) VALUES (?, ?, ?) ON CONFLICT (cve) DO UPDATE SET"
                        # A naming never takes back a newer one's date.
                        " updated = CASE WHEN updated IS NULL THEN excluded.updated WHEN excluded.updated IS NULL"
                        " THEN updated ELSE max(updated, excluded.updated) END, at = coalesce(excluded.at, at),"
                        " failed = CASE WHEN excluded.at IS NULL THEN failed ELSE 0 END", (cve, updated, at))

    def record_failed(self, cve):
        self.db.execute("UPDATE record_ask SET failed = failed + 1 WHERE cve = ?", (cve,))
        return self.one("SELECT failed FROM record_ask WHERE cve = ?", cve)

    def unask_record(self, cve):
        self.db.execute("DELETE FROM record_ask WHERE cve = ?", (cve,))

    def began(self):
        return self.one("SELECT at FROM began")

    def begin(self, at):
        """Written once: a start on an empty store. A later start finds it."""
        self.db.execute("INSERT OR IGNORE INTO began (one, at) VALUES (1, ?)", (at,))

    def opened(self):
        """The cut the kept facts were last looked through at, or None before it ever moved."""
        return self.one("SELECT cut FROM opened")

    def open(self, cut):
        self.db.execute("INSERT INTO opened (one, cut) VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET cut = excluded.cut",
                        (cut,))

    def unheld(self, source):
        """What a Source says of each CVE that no Incident holds, as kept (`fact`)."""
        return [json.loads(facts) for (facts,) in self.db.execute(
            "SELECT facts FROM fact WHERE source = ? AND cve NOT IN (SELECT cve FROM incident_cve) ORDER BY cve",
            (source,))]

    def fact(self, cve, source):
        """What a Source says about a CVE as last read (`Kept`: its hash, its facts), or None."""
        row = self.db.execute("SELECT hash, facts FROM fact WHERE cve = ? AND source = ?", (cve, source)).fetchone()
        return row and Kept(*row)

    def keep_fact(self, cve, source, hash, facts, seen=None):
        """What a Source says of a CVE, as last read. A change of the catalog's or NVD's marks the Incident holding the
        CVE `fact`: they are in its document (a listing and its day, NVD's names). A distribution's lines make its
        distribution rows (`redistro`), which mark it `distro` when they change. One the document carries marks it
        `fact` too, and makes no rows, and so does GitHub's advisories'. Another Source's (EPSS's) makes no rows and
        marks nothing: no document carries it, its values go out in files of their own. `seen`: when the Source named
        the CVE (`forget_facts`)."""
        before = self.fact(cve, source)
        self.db.execute("INSERT INTO fact (cve, source, hash, facts, seen) VALUES (?, ?, ?, ?, ?) ON CONFLICT (cve,"
                        " source) DO UPDATE SET hash = excluded.hash, facts = excluded.facts, seen = excluded.seen",
                        (cve, source, hash, facts, seen))
        held = self.incident_of_cve(cve)
        if held is not None and (before is None or before.hash != hash):
            if source in self.distributions:
                self.redistro(held)
            elif (source in (KEV, NVD) or source in self.carried) and held not in self.begun:
                self.mark(held, "fact")
        if source in (KEV, NVD):
            self.rescore(self.incident_of_cve(cve))

    def keep_stated(self, source, stated):
        """What a Source's file states of itself, as last read (JSON)."""
        self.db.execute("INSERT INTO fact_file (source, stated) VALUES (?, ?) ON CONFLICT (source) DO UPDATE"
                        " SET stated = excluded.stated", (source, stated))

    def epss_kept(self):
        """{a kept EPSS file's score date: its model version}"""
        return dict(self.db.execute("SELECT score_date, model_version FROM epss_snapshot"))

    def epss_body(self, score_date):
        return self.one("SELECT body FROM epss_snapshot WHERE score_date = ?", score_date)

    def keep_epss_day(self, day, body, risers, gone):
        """A day compared (`Processor.risen`): its file, its row and its risers, each with whether the catalog of
        attacked CVEs lists it and an Incident holds it now; the files `gone` (past epss_history_days) go."""
        score_date, model = day[:2]
        self.db.execute("INSERT INTO epss_snapshot (score_date, model_version, body) VALUES (?, ?, ?)",
                        (score_date, model, body))
        self.db.executemany("DELETE FROM epss_snapshot WHERE score_date = ?", [(one,) for one in gone])
        self.db.execute("INSERT INTO epss_day (score_date, model_version, up, down, risers, no_rise)"
                        " VALUES (?, ?, ?, ?, ?, ?)", day)
        self.db.executemany(
            "INSERT INTO epss_riser (score_date, cve, was, now, was_date, in_kev, held) VALUES (?1, ?2, ?3, ?4, ?5,"
            " EXISTS (SELECT 1 FROM fact WHERE cve = ?2 AND source = ?6), EXISTS (SELECT 1 FROM incident_cve"
            " WHERE cve = ?2))", [(score_date, cve, was, now, was_date, KEV) for cve, was, now, was_date in risers])

    def facts_of(self, source):
        """{a CVE: the hash of what this Source says of it, as last read}"""
        return dict(self.db.execute("SELECT cve, hash FROM fact WHERE source = ?", (source,)))

    def naming(self, source, ghsa):
        """The CVEs whose kept fact of this Source (GitHub's advisories) holds what the advisory of this id says."""
        kept = self.db.execute("SELECT cve, facts FROM fact WHERE source = ? AND instr(facts, ?)",
                               (source, f'"{ghsa}"'))
        return {cve for cve, facts in kept if any(one["ghsa_id"] == ghsa for one in json.loads(facts))}

    def forget_facts(self, source, before):
        """This Source's facts of the CVEs nobody holds that it last named before `before`. Returns how many went."""
        return self.db.execute("DELETE FROM fact WHERE source = ? AND seen < ? AND cve NOT IN (SELECT cve FROM"
                               " incident_cve)", (source, before)).rowcount

    def drop_fact(self, cve, source):
        gone = self.db.execute("DELETE FROM fact WHERE cve = ? AND source = ?", (cve, source)).rowcount
        if source in (KEV, NVD):
            self.rescore(self.incident_of_cve(cve))
        elif gone and source in self.distributions:
            self.redistro(self.incident_of_cve(cve))
        elif gone and source in self.carried and (held := self.incident_of_cve(cve)) is not None:
            self.mark(held, "fact")  # gone from the document

    def gated(self, sources):
        """The held CVEs that a gate Source's data knows: only these are looked up."""
        if not sources:
            return set()
        return set(self.column(f"SELECT DISTINCT fact.cve FROM fact JOIN incident_cve USING (cve) WHERE fact.source"
                               f" IN ({', '.join('?' * len(sources))})", *sources))

    def lookups(self, source):
        """{a CVE: its lookup (a dict of the row)} of one signal's Source."""
        cursor = self.db.execute("SELECT * FROM lookup WHERE source = ?", (source,))
        names = [one[0] for one in cursor.description]
        return {row[0]: dict(zip(names, row)) for row in cursor}

    def lookup_at(self, address):
        """The lookup asked at this address, or None."""
        cursor = self.db.execute("SELECT * FROM lookup WHERE address = ?", (address,))
        row = cursor.fetchone()
        return row and dict(zip([one[0] for one in cursor.description], row))

    def keep_lookup(self, row):
        self.db.execute("INSERT OR REPLACE INTO lookup (cve, source, address, first, lined, listed, asking, tries, read)"
                        " VALUES (:cve, :source, :address, :first, :lined, :listed, :asking, :tries, :read)",
                        {"read": None} | row)

    def keep_notice(self, source, notice):
        self.db.execute("INSERT OR REPLACE INTO notice (id, source, published, cves, packages) VALUES (?, ?, ?, ?, ?)",
                        (notice["id"], source, notice["published"], json.dumps(notice["cves"]),
                         json.dumps(notice["packages"], ensure_ascii=False)))

    def notices(self, source):
        """A notice log's kept notices, the oldest first."""
        return [{"id": id, "published": published, "cves": json.loads(cves), "packages": json.loads(packages)}
                for id, published, cves, packages in self.db.execute(
                    "SELECT id, published, cves, packages FROM notice WHERE source = ? ORDER BY published, id", (source,))]

    def forget_notices(self, source, before, giving=()):
        """A notice log's notices published before `before`, but those that give a held CVE a row (`giving`)."""
        self.db.execute(f"DELETE FROM notice WHERE source = ? AND published < ? AND id NOT IN"
                        f" ({', '.join('?' * len(giving))})", (source, before, *giving))

    def drop_lookup(self, cve, source):
        self.db.execute("DELETE FROM lookup WHERE cve = ? AND source = ?", (cve, source))

    def unwork(self, address):
        self.db.execute("DELETE FROM worked WHERE address = ?", (address,))

    def held(self):
        """Every CVE an Incident holds."""
        return set(self.column("SELECT cve FROM incident_cve"))

    def page(self, address):
        """(the hash, the text, where it landed or None, when it last changed) of a page as last read, or None."""
        return self.db.execute("SELECT hash, text, landed, changed FROM page WHERE address = ?", (address,)).fetchone()

    def published(self, address):
        """The time the kept page states it was published, as it writes it; None: no page, or it states none."""
        return self.one("SELECT published FROM page WHERE address = ?", address)

    def state(self, address, published):
        self.db.execute("UPDATE page SET published = ? WHERE address = ?", (published, address))

    def land(self, address, landed):
        self.relanded(address, landing_key(landed))
        self.db.execute("UPDATE page SET landed = ?, landed_key = ? WHERE address = ?",
                        (landed, landing_key(landed), address))

    def relanded(self, address, key):
        """Before a page's landing key is written (None: the page goes): when it changes, the Incidents with a Mention
        at the page, or at any kept page that landed at the old key or at the new one, are gathered for their list of
        Mentions. A list takes a landing only where one kept page alone landed (`mentions.listed`): a second page at a
        key changes the Incidents of the first."""
        old = self.one("SELECT landed_key FROM page WHERE address = ?", address)
        if old != key:
            self.reworded |= set(self.column("SELECT DISTINCT incident FROM mention WHERE address = ? OR address IN"
                                             " (SELECT address FROM page WHERE landed_key IN (?, ?))", address, old, key))

    def landed_alone(self, key):
        """Whether one kept page alone landed at this landing key: one that two asked addresses led to is nobody's."""
        return self.one("SELECT count(*) FROM page WHERE landed_key = ?", key) == 1

    def pages_linking(self, address):
        """The pages whose text has this address."""
        return self.column("SELECT page FROM page_link WHERE target = ? ORDER BY page", address)

    def keep_page(self, address, hash, text, changed, landed=None, published=None):
        """`published`: the time the page states it was published, as written; one it stated before stays when it
        states none now."""
        self.relanded(address, landing_key(landed))
        self.db.execute("INSERT INTO page (address, hash, text, changed, landed, landed_key, published)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?)"
                        " ON CONFLICT (address) DO UPDATE SET hash = excluded.hash, text = excluded.text,"
                        " changed = excluded.changed, landed = excluded.landed, landed_key = excluded.landed_key,"
                        " published = coalesce(excluded.published, published)",
                        (address, hash, text, changed, landed, landing_key(landed), published))
        self.db.execute("DELETE FROM page_link WHERE page = ?", (address,))
        self.link_page(address, text)

    def link_page(self, address, text):
        self.db.executemany("INSERT OR IGNORE INTO page_link (target, page) VALUES (?, ?)",
                            # As the linking reads an address out of a text: without the stop or comma that follows it.
                            ((target, address) for target in {found.rstrip(".,;") for found in LINK.findall(text)}))

    # Who wants which address.

    def want(self, incident, address):
        self.db.execute("INSERT OR IGNORE INTO want (address, incident) VALUES (?, ?)", (address, incident))

    def resting(self, address, now):
        """Whether the Fetcher leaves the Asked address alone now, resting after refusals of it or of its host's
        pages (its own tables, read only)."""
        return (self.one("SELECT 1 FROM asked_refused WHERE address = ? AND rest > ?", address, now) is not None
                or self.one("SELECT 1 FROM asked_host_refused WHERE host = ? AND rest > ?", host_of(address), now)
                is not None)

    def wanting(self, address):
        return self.column("SELECT incident FROM want WHERE address = ? ORDER BY incident", address)

    def end(self, address, days, urgent_days):
        """Until when the address is wanted: the latest end among the Incidents that want it, each counted from its
        own start by its own level. None: nobody wants it."""
        return self.one("SELECT max(first_seen + 86400 * CASE WHEN urgent THEN ? ELSE ? END) FROM want JOIN incident"
                        " ON incident.id = want.incident WHERE want.address = ?", urgent_days, days, address)

    def wants_of(self, incident):
        return self.column("SELECT address FROM want WHERE incident = ?", incident)

    # The pages the Summarizer named.

    def waiting(self, address):
        """Whether the address was named and its first answer since is still to be worked."""
        return self.one("SELECT 1 FROM named_wait WHERE address = ?", address) is not None

    def wait(self, address, at):
        self.db.execute("INSERT OR IGNORE INTO named_wait (address, at) VALUES (?, ?)", (address, at))

    def waits(self):
        """[(a named address waiting for its answer, the end of its asking as a named page or None)]"""
        return [tuple(row) for row in self.db.execute("SELECT address, until FROM named_wait ORDER BY address")]

    def wait_until(self, address, until=None):
        """The end of a waiting address's asking as a named page; given one and none is there, it is written."""
        if until is not None:
            self.db.execute("UPDATE named_wait SET until = coalesce(until, ?) WHERE address = ?", (until, address))
        return self.one("SELECT until FROM named_wait WHERE address = ?", address)

    def unworked(self, address):
        """Whether an answer of this Asked address is stored and still to be worked."""
        return self.one("SELECT 1 FROM answer WHERE source IS NULL AND address = ? AND id > ?", address,
                        self.one("SELECT answer FROM position WHERE part = ?", PROCESSOR) or 0) is not None

    def named_answer(self, address):
        """(when, whether a page text is kept) of a named page that has had its answer, or None."""
        return self.db.execute("SELECT at, text FROM named_answer WHERE address = ?", (address,)).fetchone()

    def answer_named(self, address, at, text):
        self.db.execute("DELETE FROM named_wait WHERE address = ?", (address,))
        self.db.execute("INSERT OR REPLACE INTO named_answer (address, at, text) VALUES (?, ?, ?)",
                        (address, at, int(text)))

    def named_before(self, before):
        """The named pages whose answer came before `before`."""
        return self.column("SELECT address FROM named_answer WHERE at < ? ORDER BY address", before)

    def unname(self, address):
        self.db.execute("DELETE FROM named_answer WHERE address = ?", (address,))

    def forget(self, address):
        """An address asked no more: what was read of it goes, so that asked again it is read as new."""
        self.relanded(address, None)
        for table in ("page", "worked"):
            self.db.execute(f"DELETE FROM {table} WHERE address = ?", (address,))
        self.db.execute("DELETE FROM page_link WHERE page = ?", (address,))
