"""The one SQLite file the parts of the Pipeline share, as the Fetcher and the Processor see it."""

import hashlib
import json
import sqlite3
import time
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
-- A body as the host sent it, with gzip undone when it travelled compressed. Kept once per identical bytes: the hash
-- is of those bytes. Kept compressed with zlib (`compressed` 1, body_zlib_level); a row of a store from before is raw.
CREATE TABLE IF NOT EXISTS body (
    id INTEGER PRIMARY KEY,
    sha256 BLOB NOT NULL UNIQUE,
    bytes BLOB NOT NULL,
    compressed INTEGER NOT NULL DEFAULT 0
);
-- The Markdown made of an HTML body, kept once per identical text like the bodies.
CREATE TABLE IF NOT EXISTS markdown (
    id INTEGER PRIMARY KEY,
    sha256 BLOB NOT NULL UNIQUE,
    text TEXT NOT NULL
);
-- One row per request. AUTOINCREMENT: an id is never used again after a delete, so it is the Processor's read position.
CREATE TABLE IF NOT EXISTS answer (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT,
    address TEXT NOT NULL,
    asked_at TEXT NOT NULL,
    answered_at TEXT NOT NULL,
    status INTEGER,
    headers TEXT,
    body INTEGER REFERENCES body(id),
    markdown INTEGER REFERENCES markdown(id),
    unconverted TEXT,  -- why an HTML body has no Markdown; NULL for a body that is not HTML
    came_from TEXT,  -- the address that answered when a redirect led elsewhere; NULL when the asked one answered
    failure TEXT,
    read TEXT,     -- the read this request is part of: one turn of a Source, all its pages
    page INTEGER,  -- which page of that read, from 0
    since REAL,    -- the window that read asked, of a windowed Source's read by the Fetcher; NULL for any other
    until REAL
);
-- The Fetcher's own: when each Source's last read started, and where its last successful window ended. Answers
-- cannot say, since the Processor deletes them.
CREATE TABLE IF NOT EXISTS progress (
    source TEXT PRIMARY KEY,
    started REAL NOT NULL,
    window_end REAL
);
-- Asked addresses, written by the Processor and only read by the Fetcher: fetch this address again every `interval`
-- seconds, until the time `until`.
CREATE TABLE IF NOT EXISTS asked (
    address TEXT PRIMARY KEY,
    interval REAL NOT NULL CHECK (typeof(interval) IN ('integer', 'real') AND interval > 0),
    until REAL NOT NULL CHECK (typeof(until) IN ('integer', 'real')),
    rests INTEGER NOT NULL DEFAULT 1,  -- 0: never rests on refusals (a CVE's record keeps its own rule)
    conditional INTEGER NOT NULL DEFAULT 0  -- 1: asked "changed since?" with its last good answer's validator
);
-- Written by the Processor and only taken by the Fetcher: a windowed Source the Processor could not read whole is read
-- again from `since`, where its windows were last read without a hole. Taken at the Source's next turn.
CREATE TABLE IF NOT EXISTS again (
    source TEXT PRIMARY KEY,
    since REAL NOT NULL
);
-- The Fetcher's own: when each Asked address was last asked, so that a restart goes on from there.
CREATE TABLE IF NOT EXISTS asked_progress (
    address TEXT PRIMARY KEY,
    started REAL NOT NULL
);
-- The Fetcher's own: an Asked address's refusals in a row, and until when it rests after too many.
CREATE TABLE IF NOT EXISTS asked_refused (
    address TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    rest REAL
);
-- The Fetcher's own: a host's refusals in a row across its resting Asked addresses, and until when they all rest.
CREATE TABLE IF NOT EXISTS asked_host_refused (
    host TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    rest REAL
);
-- Signs of life: a part's name and when it last said it was alive.
CREATE TABLE IF NOT EXISTS alive (
    part TEXT PRIMARY KEY,
    at REAL NOT NULL
);
-- A part whose silence was told, and when: every part watches the others, and one silence is told once.
CREATE TABLE IF NOT EXISTS silence (
    part TEXT PRIMARY KEY,
    told REAL NOT NULL
);
-- The Fetcher's own, so that a restart forgets nothing: when the next request to a host may start, and each
-- Source's failed reads in a row with the time of the last alert about it.
CREATE TABLE IF NOT EXISTS pacing (
    host TEXT PRIMARY KEY,
    free REAL NOT NULL
);
-- The reads that got every page, of the Sources whose answers are kept as a chain (chain_overlap_seconds): the span
-- each asked and its last answer. Written by the Fetcher and the program for past days; the Processor thins the
-- Source's answers by it, and takes a read's line away with its answers.
CREATE TABLE IF NOT EXISTS whole (
    source TEXT NOT NULL,
    read TEXT NOT NULL,
    since REAL NOT NULL,
    until REAL NOT NULL,
    last INTEGER NOT NULL,
    PRIMARY KEY (source, read)
);
CREATE TABLE IF NOT EXISTS failing (
    source TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    alerted REAL
);
-- The Fetcher's own, so that a restart goes on counting: a host's refusals in a row, and its last alert about them.
CREATE TABLE IF NOT EXISTS host_refused (
    host TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    alerted REAL
);
-- For the delete: whether another answer still has a body or a Markdown, and the earlier answers of an address.
CREATE INDEX IF NOT EXISTS answer_body ON answer (body);
CREATE INDEX IF NOT EXISTS answer_markdown ON answer (markdown);
CREATE INDEX IF NOT EXISTS answer_address ON answer (address);
CREATE INDEX IF NOT EXISTS answer_source_time ON answer (source, answered_at);
CREATE INDEX IF NOT EXISTS asked_until ON asked (until);
"""
# Each part's name in the signs of life (and, for the three after the Fetcher, its log folder).
FETCHER, PROCESSOR, SUMMARIZER, PUBLISHER = "fetcher", "processor", "summarizer", "publisher"
# What a Source's name begins with in the progress of the program for past days (`pipeline/past.py`): the Fetcher's
# row of that Source is another. The Processor reads these rows for its cut.
PAST = "past:"
# Marks for the Publisher alone: a change of whether an Incident is on the Board. The Summarizer reads past them: it
# reads the Board itself at each step, for the product names (`summarizer.runner.rename`). A change of its
# distribution rows (`distro`) is in its document: the Summarizer's.
FOR_PUBLISHER = ("board",)
# The names of the Publisher's two places in the store, the code's own: not settings. The Summarizer reads how far the
# Publisher has taken the Processor's marks (`MARKS`).
DOCUMENTS, MARKS = "documents", "marks"
# The Incident `i` (the Processor's row) has pages to be named: it is new, or holds a record not there at its last
# naming.
UNNAMED = ("(NOT EXISTS (SELECT 1 FROM naming AS g WHERE g.incident = i.address AND g.cve = '')"
           " OR EXISTS (SELECT 1 FROM incident_cve AS c JOIN record AS r ON r.cve = c.cve WHERE c.incident = i.id"
           " AND NOT EXISTS (SELECT 1 FROM naming AS g WHERE g.incident = i.address AND g.cve = c.cve)))")
# The Incident `i` has something to read: a kept record of one of its CVEs, a kept page text (one it tracks or one
# named for it) or the text or the title of a Mention. One rule for the titles and the Summaries.
READABLE = ("(EXISTS (SELECT 1 FROM incident_cve AS c JOIN record AS r ON r.cve = c.cve WHERE c.incident = i.id)"
            " OR EXISTS (SELECT 1 FROM page AS p WHERE p.text <> '' AND (p.address IN (SELECT address FROM want"
            " WHERE incident = i.id) OR p.address IN (SELECT address FROM named_for WHERE incident = i.address)))"
            " OR EXISTS (SELECT 1 FROM mention AS m WHERE m.incident = i.id AND (m.text <> '' OR m.title <> '')))")


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def body_bytes(db, id):
    """A body's bytes as the host sent them, or None when there is no such row: zlib undone where it was kept so."""
    row = db.execute("SELECT bytes, compressed FROM body WHERE id = ?", (id,)).fetchone()
    return row and (zlib.decompress(row[0]) if row[1] else row[0])


def busy(error):
    """A lock waited for past its time, as the store tells it (`Store.__init__`): the Summarizer's program and the
    Publisher's go on past it."""
    return getattr(error, "sqlite_errorcode", 0) & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


@contextmanager
def writing(db):
    """One short write transaction on the connection (it commits each statement by itself): all of it or nothing."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:  # SQLite may have undone it already (a failed COMMIT)
            db.execute("ROLLBACK")
        raise


def has_table(db, table):
    """Whether the store has this table (another part's, made when that part first opens the store)."""
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone() is not None


def unsummarized(db):
    """The Incidents the Processor holds, in the order of arrival, that have no stored Summary or are due one again,
    were not given up, whose pages are named and have each had their answer, and that have something to read: the
    Summarizer's waiting work (`summarizer.tables.Tables.unsummarized`). Only reads; none while the Processor's or the
    Summarizer's tables are not made yet."""
    if not (has_table(db, "incident") and has_table(db, "summary_document")):
        return []
    return [address for address, in db.execute(
        "SELECT address FROM incident AS i WHERE (address NOT IN (SELECT address FROM summary_document)"
        " OR address IN (SELECT address FROM summary_due))"
        " AND address NOT IN (SELECT address FROM summary_failure WHERE final) AND NOT " + UNNAMED + " AND NOT EXISTS (SELECT 1"
        " FROM named_for AS d WHERE d.incident = i.address AND d.address NOT IN (SELECT address"
        " FROM named_answer)) AND " + READABLE + " ORDER BY id")]


def columns(db, table):
    """The names of the table's columns; none for a table the store does not have."""
    return [row[1] for row in db.execute(f"PRAGMA table_info({table})")]


class Store:
    def __init__(self, path, wait=30, level=6):
        """`wait`: how long a write waits for the other program's (store_wait_seconds). `level`: of the zlib a body is
        kept with (body_zlib_level)."""
        self.path, self.level = path, level
        self.db = sqlite3.connect(path, timeout=wait, isolation_level=None)
        try:
            self.db.row_factory = sqlite3.Row
            end = time.monotonic() + wait
            while True:  # a new store opened by both programs at once: SQLite refuses the second at once, with no wait
                try:
                    self.db.execute("PRAGMA journal_mode = WAL")
                    break
                except sqlite3.OperationalError as error:  # only a lock is waited out: a store that cannot be written
                    locked = error.sqlite_errorcode & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)  # fails at once
                    if not locked or time.monotonic() >= end:
                        raise
                    time.sleep(0.05)
            # No disk sync at every commit, only at a checkpoint: the file cannot be corrupted by it (SQLite's own word for
            # WAL), and all a power cut can take is the last answers, which the next turn fetches again.
            self.db.execute("PRAGMA synchronous = NORMAL")
            self.db.executescript(SCHEMA)
            # Columns a store from before lacks: `rests`, `came_from`, `conditional`, the window an answer was asked
            # for, a body's mark of being kept compressed (12-13: its old rows raw).
            for table, column, kind in (("asked", "rests", "INTEGER NOT NULL DEFAULT 1"), ("answer", "came_from", "TEXT"),
                                        ("asked", "conditional", "INTEGER NOT NULL DEFAULT 0"),
                                        ("answer", "since", "REAL"), ("answer", "until", "REAL"),
                                        ("body", "compressed", "INTEGER NOT NULL DEFAULT 0")):
                if column not in columns(self.db, table):
                    try:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
                    except sqlite3.OperationalError:  # the other program added it a moment ago
                        if column not in columns(self.db, table):
                            raise
        except BaseException:  # a store that was not opened holds its file no longer (a busy one is opened again)
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def progress(self):
        """{Source: (when its last read started, where its last successful window ended or None)}."""
        return {source: (started, end) for source, started, end in self.db.execute("SELECT * FROM progress")}

    def paced(self):
        """{host: when the next request to it may start}, as the Fetcher last wrote it."""
        return dict(tuple(row) for row in self.db.execute("SELECT host, free FROM pacing"))

    def pace(self, host, free):
        """The host is not free before `free`; never sooner than another program on the store wrote."""
        self.db.execute("INSERT INTO pacing (host, free) VALUES (?, ?) ON CONFLICT (host) DO UPDATE"
                        " SET free = MAX(pacing.free, excluded.free)", (host, free))

    def take(self, host, now, free):
        """One program's claim of a host's next request, in one statement so that of two programs on the store one
        has it: (whether this one has it, when the host is free). Taken, the host is not free before `free`."""
        taken = self.db.execute("INSERT INTO pacing (host, free) VALUES (?, ?) ON CONFLICT (host) DO UPDATE"
                                " SET free = excluded.free WHERE pacing.free <= ?", (host, free, now)).rowcount == 1
        if taken:
            return True, free
        row = self.db.execute("SELECT free FROM pacing WHERE host = ?", (host,)).fetchone()
        return False, row[0] if row else now  # forgotten in between: free now, and the next look claims it

    def forget_paced(self, now):
        """A host that may be asked again needs no row."""
        self.db.execute("DELETE FROM pacing WHERE free <= ?", (now,))

    def failing(self):
        """{Source: (its failed reads in a row, when the last alert about it went out or None)}."""
        return {source: (count, alerted) for source, count, alerted in self.db.execute("SELECT * FROM failing")}

    def failed(self, source, count, alerted):
        self.db.execute("INSERT INTO failing (source, count, alerted) VALUES (?, ?, ?) ON CONFLICT (source)"
                        " DO UPDATE SET count = excluded.count, alerted = excluded.alerted", (source, count, alerted))

    def recovered(self, source):
        self.db.execute("DELETE FROM failing WHERE source = ?", (source,))

    def hosts_refused(self):
        """{host: (its refusals in a row, when the last alert about them went out or None)}."""
        return {host: (count, alerted) for host, count, alerted in self.db.execute("SELECT * FROM host_refused")}

    def host_refused(self, host, count, alerted):
        """A host's refusals in a row; at 0 it needs no row."""
        if count:
            self.db.execute("INSERT INTO host_refused (host, count, alerted) VALUES (?, ?, ?) ON CONFLICT (host)"
                            " DO UPDATE SET count = excluded.count, alerted = excluded.alerted", (host, count, alerted))
        else:
            self.db.execute("DELETE FROM host_refused WHERE host = ?", (host,))

    def ask(self, address, interval, until, rests=True, conditional=False):
        """The Processor's: fetch `address` every `interval` seconds until the time `until`; written again, it changes.
        `rests`: refused asked_refusals times in a row, it is left alone asked_rest_seconds. `conditional`: asked
        "changed since?" with the validator of its last good answer still in the store (the Processor keeps it)."""
        self.db.execute("INSERT INTO asked (address, interval, until, rests, conditional) VALUES (?, ?, ?, ?, ?)"
                        " ON CONFLICT (address) DO UPDATE SET interval = excluded.interval, until = excluded.until,"
                        " rests = excluded.rests, conditional = excluded.conditional",
                        (address, interval, until, int(rests), int(conditional)))

    def unask(self, address):
        """The Processor's."""
        self.db.execute("DELETE FROM asked WHERE address = ?", (address,))

    def asked(self, now):
        """[(address, interval, whether it rests on refusals, whether it is asked "changed since?")] of every Asked
        address whose end has not come."""
        return [(address, interval, bool(rests), bool(conditional)) for address, interval, rests, conditional in
                self.db.execute("SELECT address, interval, rests, conditional FROM asked WHERE until >= ? ORDER BY rowid",
                                (now,))]

    def asked_progress(self):
        """{address: when it was last asked}, for the addresses still asked; the rest is forgotten."""
        self.db.execute("DELETE FROM asked_progress WHERE address NOT IN (SELECT address FROM asked)")
        return dict(tuple(row) for row in self.db.execute("SELECT address, started FROM asked_progress"))

    def asked_refused(self):
        """{address: (its refusals in a row, until when it rests or None)}, for the addresses still asked."""
        self.db.execute("DELETE FROM asked_refused WHERE address NOT IN (SELECT address FROM asked)")
        return {address: (count, rest) for address, count, rest in self.db.execute("SELECT * FROM asked_refused")}

    def refused(self, address, count, rest):
        """An Asked address's refusals in a row; at 0 with no rest it needs no row."""
        if count or rest is not None:
            self.db.execute("INSERT INTO asked_refused (address, count, rest) VALUES (?, ?, ?) ON CONFLICT (address)"
                            " DO UPDATE SET count = excluded.count, rest = excluded.rest", (address, count, rest))
        else:
            self.db.execute("DELETE FROM asked_refused WHERE address = ?", (address,))

    def asked_hosts_refused(self):
        """{host: (its resting Asked addresses' refusals in a row, until when they rest or None)}."""
        return {host: (count, rest) for host, count, rest in self.db.execute("SELECT * FROM asked_host_refused")}

    def host_rests(self, host, count, rest):
        """A host's refusals in a row across its resting Asked addresses; at 0 with no rest it needs no row."""
        if count or rest is not None:
            self.db.execute("INSERT INTO asked_host_refused (host, count, rest) VALUES (?, ?, ?) ON CONFLICT (host)"
                            " DO UPDATE SET count = excluded.count, rest = excluded.rest", (host, count, rest))
        else:
            self.db.execute("DELETE FROM asked_host_refused WHERE host = ?", (host,))

    def counts(self):
        """For the log's status line: how many answers and bodies, and the size of the file with its write-ahead log."""
        answers, bodies = (self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("answer", "body"))
        files = [Path(f"{self.path}{suffix}") for suffix in ("", "-wal")]
        return {"answers": answers, "bodies": bodies, "store_bytes": sum(f.stat().st_size for f in files if f.exists())}

    def alive(self, part, at):
        self.db.execute("INSERT INTO alive (part, at) VALUES (?, ?) ON CONFLICT (part) DO UPDATE SET at = excluded.at",
                        (part, at))

    def last_alive(self, part):
        row = self.db.execute("SELECT at FROM alive WHERE part = ?", (part,)).fetchone()
        return row and row[0]

    def silent(self, part, at):
        """Takes the telling of a part's silence: True for the one caller that is to tell it."""
        return self.db.execute("INSERT OR IGNORE INTO silence (part, told) VALUES (?, ?)", (part, at)).rowcount == 1

    def is_silent(self, part):
        """Whether the part's silence was told and has not ended: the alert's own meaning of a part that is dead."""
        return bool(self.db.execute("SELECT 1 FROM silence WHERE part = ?", (part,)).fetchone())

    def back(self, part):
        """Takes the telling of a silence's end: True for the one caller that is to tell it."""
        return self.db.execute("DELETE FROM silence WHERE part = ?", (part,)).rowcount == 1

    def answers(self, after=0):
        """The Processor's read: the answers stored after a position, in the order they were stored."""
        return self.db.execute("SELECT * FROM answer WHERE id > ? ORDER BY id", (after,)).fetchall()

    def conditions(self, source, address):
        """The headers that ask a host "changed since?" of an address: from the last good answer of it still in the
        store (the Processor keeps it while 304s come), the ETag when it is strong and the date beside it, else the
        date, else the weak ETag as given. None when no such answer is left or it gave none of them: the request is a
        plain one."""
        row = self.db.execute("SELECT headers FROM answer WHERE source IS ? AND address = ? AND status = 200"
                              " AND body IS NOT NULL ORDER BY id DESC LIMIT 1", (source, address)).fetchone()
        given = {name.lower(): value for name, value in json.loads(row[0] or "[]")} if row else {}
        etag = given.get("etag", "")
        date = {"If-Modified-Since": given["last-modified"]} if given.get("last-modified") else {}
        if etag.startswith('"'):
            # The date beside it: a host that keeps the standard decides by the ETag and passes over the date; CISA's
            # list answers 200 to its own strong ETag and 304 to the date, alone or beside the ETag.
            return {"If-None-Match": etag} | date
        if date:  # before a weak ETag (W/"..."): Red Hat ignores the ETag header
            return date
        if etag.startswith('W/"'):  # weak and no date, the CVE list's log: GitHub answers 304 to it as given
            return {"If-None-Match": etag}
        return None

    def delete_answer(self, id):
        """The Processor's, never the Fetcher's: removes one answer, and in the same transaction its body and its
        Markdown when no other answer has them."""
        with writing(self.db):
            self.remove_answer(id)

    def remove_answer(self, id):
        """The same, inside a transaction the Processor has open: with the change that made the answer needless."""
        row = self.db.execute("SELECT body, markdown FROM answer WHERE id = ?", (id,)).fetchone()
        self.db.execute("DELETE FROM answer WHERE id = ?", (id,))
        for table in ("body", "markdown") if row else ():
            self.db.execute(f"DELETE FROM {table} WHERE id = ? AND NOT EXISTS"
                            f" (SELECT 1 FROM answer WHERE {table} = ?)", (row[table], row[table]))

    def window_read(self, source, end, started):
        self.db.execute("INSERT INTO progress (source, started, window_end) VALUES (?, ?, ?)"
                        " ON CONFLICT (source) DO UPDATE SET window_end = excluded.window_end", (source, started, end))

    def past_read(self, source, end, began):
        """The program for past days' row (`PAST`): how far back it has asked, and when it began the day of that read,
        so that a restart keeps its pace. The Fetcher's rows are written by `window_read` alone."""
        self.db.execute("INSERT INTO progress (source, started, window_end) VALUES (?, ?, ?) ON CONFLICT (source)"
                        " DO UPDATE SET started = excluded.started, window_end = excluded.window_end",
                        (source, began, end))

    def ask_again(self, source, since):
        """The Processor's, inside its own transaction: the windowed Source is read again from the time `since`."""
        self.db.execute("INSERT INTO again (source, since) VALUES (?, ?) ON CONFLICT (source) DO UPDATE"
                        " SET since = excluded.since", (source, since))

    def take_again(self, source, end, started):
        """The Fetcher's, at a windowed Source's turn: the Processor's row of it in `again` is taken, and the Source's
        window end, `end` now, moved back to the row's time (up to where its windows were read whole), never forward:
        the next window starts an overlap before it, as after any read, so it holds that time also where the Fetcher
        asks narrower windows. One transaction: a restart finds the row or the moved end. Returns the end."""
        with writing(self.db):
            row = self.db.execute("SELECT since FROM again WHERE source = ?", (source,)).fetchone()
            if row is not None:
                self.db.execute("DELETE FROM again WHERE source = ?", (source,))
                if row[0] < end:
                    end = row[0]
                    self.window_read(source, end, started)
        return end

    def whole(self, source, read, since, until, last):
        """A read that got every page: the span it asked and its last answer's row."""
        self.db.execute("INSERT OR REPLACE INTO whole (source, read, since, until, last) VALUES (?, ?, ?, ?, ?)",
                        (source, read, since, until, last))

    def once(self, table, digest, **values):
        self.db.execute(f"INSERT OR IGNORE INTO {table} (sha256, {', '.join(values)}) VALUES (?{', ?' * len(values)})",
                        (digest, *values.values()))
        return self.db.execute(f"SELECT id FROM {table} WHERE sha256 = ?", (digest,)).fetchone()[0]

    def add_answer(self, *, source, address, asked_at, answered_at, status, headers, body, failure, read, page,
                   read_started, markdown=None, unconverted=None, came_from=None, since=None, until=None):
        """Keeps one answer as received, in one short transaction, and returns its row's number. Identical bytes are
        stored once, and so is identical Markdown. `since`, `until`: the window its read asked, a fact of the request."""
        body_hash = None if body is None else hashlib.sha256(body).digest()  # before the lock: a large body
        packed = None if body is None else zlib.compress(body, self.level)
        markdown_hash = None if markdown is None else hashlib.sha256(markdown.encode("utf-8")).digest()
        written = None if headers is None else json.dumps(headers)
        with writing(self.db):
            body_id = None if body is None else self.once("body", body_hash, bytes=packed, compressed=1)
            markdown_id = None if markdown is None else self.once("markdown", markdown_hash, text=markdown)
            row = self.db.execute(
                "INSERT INTO answer (source, address, asked_at, answered_at, status, headers, body, markdown,"
                " unconverted, came_from, failure, read, page, since, until)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (source, address, stamp(asked_at), stamp(answered_at), status, written, body_id, markdown_id,
                 unconverted, came_from if came_from != address else None, failure, read, page, since, until))
            if source is None:  # an Asked address
                self.db.execute("INSERT INTO asked_progress (address, started) VALUES (?, ?) ON CONFLICT (address)"
                                " DO UPDATE SET started = excluded.started", (address, read_started))
            elif read_started is not None:  # None: the program for past days, which keeps its own progress
                self.db.execute("INSERT INTO progress (source, started) VALUES (?, ?) ON CONFLICT (source)"
                                " DO UPDATE SET started = excluded.started", (source, read_started))
        return row.lastrowid
