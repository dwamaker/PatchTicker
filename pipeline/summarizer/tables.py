"""The Summarizer's own tables in the shared SQLite file, read and written in short transactions. Nobody else writes
them; of the other programs' tables the Summarizer writes only its sign of life and the telling of another part's
silence (the store's `alive` and `silence`: every part watches the other three) and deletes the Processor's marks
every reader has taken."""

import json

from pipeline.store import FOR_PUBLISHER, MARKS  # moved there: no part's module is imported
from pipeline.store import READABLE, UNNAMED, columns, has_table, unsummarized, writing  # the two and unsummarized: moved there

OF_PUBLISHER = ", ".join("?" * len(FOR_PUBLISHER))  # its placeholders in SQL

# A mark of an Incident not waiting for the Summarizer's look: what that look reflects is not deleted before it.
MARK_TAKEN = "incident NOT IN (SELECT i.id FROM incident AS i JOIN summary_woken AS w ON w.address = i.address)"
from pipeline.summarizer import batch, sheets

# The tables of the Summarizer's rows of one Incident, and the column that holds its address: they go with it.
OF_INCIDENT = (("summary", "address"), ("summary_document", "address"), ("summary_failure", "address"),
               ("quick_title", "address"), ("title_failure", "address"), ("summary_basis", "address"),
               ("summary_asked", "address"), ("summary_due", "address"), ("summary_woken", "address"),
               ("cve_lines_round", "address"), ("page_sheet", "address"), ("advisory_score", "address"),
               ("summary_batch", "address"), ("named_for", "incident"), ("naming", "incident"),
               ("incident_document", "address"), ("summary_made", "address"), ("mention_passing", "address"))

SCHEMA = """
-- What a Summary decides for the Processor, a row per Incident address. `n` rises at every write, so the Processor
-- reads only what is new; a later row of an address replaces the earlier. The Processor reads these columns.
CREATE TABLE IF NOT EXISTS summary (
    address TEXT PRIMARY KEY,
    n INTEGER NOT NULL UNIQUE,
    incident INTEGER NOT NULL,  -- 1: it is an Incident; 0: none
    product TEXT,               -- its one product, as the Summary names it first; NULL: it names none
    same_as TEXT                -- the Incident it tells the same event as, one its request listed (one with a CVE or
                                -- none: only an Incident with none is given a list); NULL: none
);
-- The last number given to a `summary` row: a number never comes again, also after the row of an Incident that went
-- has gone (the Processor reads only rows numbered past what it read).
CREATE TABLE IF NOT EXISTS summary_number (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    n INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS advisory_score (
    address TEXT NOT NULL,
    cve TEXT NOT NULL,
    cvss REAL NOT NULL,
    version TEXT NOT NULL,
    source TEXT NOT NULL,  -- the advisory page's address
    PRIMARY KEY (address, cve)
);
-- An Incident's stored Summary: one document in the shape the site reads, `at` (when it was written) inside it.
CREATE TABLE IF NOT EXISTS summary_document (
    address TEXT PRIMARY KEY,
    document TEXT NOT NULL,  -- JSON
    at REAL NOT NULL,
    words TEXT NOT NULL DEFAULT '[]'  -- JSON: runs of another script only its request's input wrote, kept for `sound`
);
-- The refused tries of an Incident's Summary since its last stored one, and the last reason (up to 400 characters).
-- final: given up at max_tries, asked no more but once when its facts change (`due.retry`: tries past max_tries tell
-- that once was had); cut: a reply was cut at its limit, every later try has the larger; draft: the last reply with
-- only soft problems ({"summary", "words"}, JSON), stored should the last try fail; refused: the reply the last try
-- got, as it came, kept only to find why it failed, never stored as a Summary. It goes with the row when a Summary is
-- stored.
CREATE TABLE IF NOT EXISTS summary_failure (
    address TEXT PRIMARY KEY,
    tries INTEGER NOT NULL,
    reason TEXT NOT NULL,
    at REAL NOT NULL,
    cut INTEGER NOT NULL DEFAULT 0,
    final INTEGER NOT NULL DEFAULT 0,
    draft TEXT,
    refused TEXT
);
-- An Incident's one document: every value the site reads of it, the Processor's material and what the Summarizer
-- judged, for the Publisher to map onto the site. `n` rises at every change, so the Publisher reads only what is new;
-- no time of its writing is kept.
CREATE TABLE IF NOT EXISTS incident_document (
    address TEXT PRIMARY KEY,
    n INTEGER NOT NULL UNIQUE,
    document TEXT NOT NULL  -- JSON
);
-- An Incident's document as made before the product table names it (`naming`): what the table is read from, so a
-- served document never feeds its own names back.
CREATE TABLE IF NOT EXISTS summary_made (
    address TEXT PRIMARY KEY,
    document TEXT NOT NULL  -- JSON
);
-- The product table's ids that are another id's Product: an id here is served as `kept`. The Publisher's move from an
-- old product page to the new one reads it.
CREATE TABLE IF NOT EXISTS product_alias (
    id TEXT PRIMARY KEY,
    kept TEXT NOT NULL
);
-- The last number given to an `incident_document` row: never given again.
CREATE TABLE IF NOT EXISTS document_number (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    n INTEGER NOT NULL
);
-- The Incidents a part of whose document was written since it was last served: left by the triggers below at every
-- write of such a part, whoever writes it, and kept in the store, so a stop between the write and the serving
-- loses none.
CREATE TABLE IF NOT EXISTS document_due (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;
-- Those of a record kept whole.
CREATE TABLE IF NOT EXISTS reference (
    cve TEXT NOT NULL,
    address TEXT NOT NULL,
    kind TEXT NOT NULL,  -- advisory (a vendor's notice), writeup or repo
    PRIMARY KEY (cve, address)
) WITHOUT ROWID;
-- An Incident's quick title: one document in the shape the site reads ({"ko": {"title", "easy_title"}, "en": {...},
-- "at"}), written when the reply gave it, kept until the Summary comes.
CREATE TABLE IF NOT EXISTS quick_title (
    address TEXT PRIMARY KEY,
    document TEXT NOT NULL,  -- JSON
    at REAL NOT NULL
);
-- Tries at a quick title that brought none (a reply that is unreadable, or left it out), and the last reason; final:
-- given up at max_tries, asked no more; refused: the item the last try's reply gave for it, as it came (JSON), NULL
-- when it gave none or could not be read: it goes with the row when the title is stored.
CREATE TABLE IF NOT EXISTS title_failure (
    address TEXT PRIMARY KEY,
    tries INTEGER NOT NULL,
    reason TEXT NOT NULL,
    at REAL NOT NULL,
    final INTEGER NOT NULL DEFAULT 0,
    refused TEXT
);
-- Whether the platform's budget is out: a row while it is, with when the next probe is due. Kept so that a restart
-- does not spend a request on every kind of work to find out.
CREATE TABLE IF NOT EXISTS summary_pause (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    probe_at REAL NOT NULL
);
-- The alert of the platform's errors in a row was sent (at), and no reply has come since: a row while so. Kept so
-- that a restart during the errors still tells their end, once.
CREATE TABLE IF NOT EXISTS summary_errors_told (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at REAL NOT NULL
);
-- This start has no API key: a row while so. The Publisher reads it: no Summary is coming.
CREATE TABLE IF NOT EXISTS summary_no_key (
    one INTEGER PRIMARY KEY CHECK (one = 1)
);
-- The pages the Summarizer names for the Processor to ask once: a line per naming, numbered upwards. The Processor
-- keeps its place in it and writes each one's first answer in its own `named_answer`.
CREATE TABLE IF NOT EXISTS named_page (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL
);
-- The pages named for an Incident (its address), each once: its Summary's turn comes when every one has had its answer.
CREATE TABLE IF NOT EXISTS named_for (
    incident TEXT NOT NULL,
    address TEXT NOT NULL,
    PRIMARY KEY (incident, address)
) WITHOUT ROWID;
-- What an Incident held when its pages were last named: a row per CVE whose record was kept then, and the CVE ''
-- once it was looked at. A record not there then (of a CVE it took, or one that arrived) has its pages named.
-- `id`, on the row of the CVE '': the Processor's id of the Incident looked at, which tells an address started again
-- as another Incident before any Summary was asked.
CREATE TABLE IF NOT EXISTS naming (
    incident TEXT NOT NULL,
    cve TEXT NOT NULL,
    id INTEGER,
    PRIMARY KEY (incident, cve)
) WITHOUT ROWID;
-- The Summarizer's place in the Processor's marks: the number of the last mark read. It moves in the transaction that
-- notes the Incidents those marks woke, so a restart reads no mark twice.
CREATE TABLE IF NOT EXISTS summary_place (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    n INTEGER NOT NULL
);
-- The newest mark of the kinds it reads that the Summarizer has read: `last_mark` never goes back when the marks
-- every reader has taken are deleted (`clear_marks`).
CREATE TABLE IF NOT EXISTS summary_mark_seen (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    n INTEGER NOT NULL
);
-- An Incident a mark woke and not looked at since (one in flight is looked at once it lands).
CREATE TABLE IF NOT EXISTS summary_woken (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;
-- An Incident with a stored Summary whose basis said, at its last look, that a Summary is due again.
CREATE TABLE IF NOT EXISTS summary_due (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;
-- The basis of the stored Summary (due.basis with `n`, the Summaries asked for), and the basis the request last
-- started was built from, each with the Processor's id of the Incident it is of: an address started again is another.
CREATE TABLE IF NOT EXISTS summary_basis (
    address TEXT PRIMARY KEY,
    incident INTEGER NOT NULL,
    basis TEXT NOT NULL  -- JSON
);
CREATE TABLE IF NOT EXISTS summary_asked (
    address TEXT PRIMARY KEY,
    incident INTEGER NOT NULL,
    basis TEXT NOT NULL,  -- JSON
    draft TEXT  -- JSON: the writer v3's draft until what came of its mend is stored (`keep_draft`); NULL: none
);
-- The rounds of per-CVE lines asked for an Incident's stored Summary (at: that Summary's; a new one starts again).
-- done: none was missing when it held this many CVEs (0: not so marked).
CREATE TABLE IF NOT EXISTS cve_lines_round (
    address TEXT PRIMARY KEY,
    at REAL NOT NULL,
    rounds INTEGER NOT NULL DEFAULT 0,
    done INTEGER NOT NULL DEFAULT 0
);
-- A vendor's notice item judged: written only here, read in order of `n` by the Processor as requests (its `position`
-- 'judged'); the Summarizer's memory, so an item is never judged twice. Not of an Incident: kept out of
-- `forget_gone`.
CREATE TABLE IF NOT EXISTS mention_kind (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    item TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('advisory', 'discussion')),
    at REAL NOT NULL,
    UNIQUE (source, item)
);
-- Tries at judging an item that brought no judgment, and the last reason; at max_tries it is an advisory.
CREATE TABLE IF NOT EXISTS judge_failure (
    source TEXT NOT NULL,
    item TEXT NOT NULL,
    tries INTEGER NOT NULL,
    reason TEXT NOT NULL,
    at REAL NOT NULL,
    PRIMARY KEY (source, item)
);
-- A written item judged against one Incident with a CVE it is a Mention of: about it, or naming it only in passing,
-- on the item's text whose digest is kept: another text is judged anew. Read by the Summarizer's reading
-- (`mentions.lowered`); no Processor's code reads it. kind NULL: tried `tries` times with no judgment yet; at
-- max_tries it is about (today's); with tries 0, the text had nothing to show (`passing.shown`): read as today.
CREATE TABLE IF NOT EXISTS mention_passing (
    address TEXT NOT NULL,  -- the Incident's
    source TEXT NOT NULL,
    item TEXT NOT NULL,
    digest TEXT NOT NULL,
    kind TEXT CHECK (kind IN ('about', 'passing')),
    tries INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    at REAL NOT NULL,
    PRIMARY KEY (address, source, item)
) WITHOUT ROWID;
"""
# The held Incidents with no CVE whose own item the Summarizer judged a discussion: the Processor placed each again
# under a new id, the same item alone, so its quick title's line is the same. shortcut: such an item dropped and
# collected again before the Summarizer's next step keeps its old title too; keep the title's line with it if a
# collected-again entry is ever seen with another title.
PLACED_AGAIN = ("SELECT i.address FROM incident AS i JOIN mention AS m ON m.incident = i.id AND m.own"
                " JOIN mention_kind AS k ON k.source = m.source AND k.item = m.item AND k.kind = 'discussion'"
                " WHERE NOT EXISTS (SELECT 1 FROM incident_cve AS c WHERE c.incident = i.id)")

# Every write of a part of an Incident's document leaves it due to be served (`document_due`): the Summary, its
# per-CVE lines and their rounds, the quick title, the failure, the advisory and page-sheet scores, a Mention's judged
# kind. A trigger inserts only an address not due yet, so it never meets a conflict: an OR IGNORE of its own is
# overruled by the writing statement's conflict handling, and an upsert's DO UPDATE failed it UNIQUE. Dropped and made
# again at every start, in one transaction: a store made before keeps no older body.
DUE_TABLES = ("summary_document", "cve_lines_round", "quick_title", "summary_failure", "advisory_score", "page_sheet", "mention_kind")
OWN_DUE = "SELECT {0}.address WHERE {0}.address NOT IN (SELECT address FROM document_due)"
# A vendor's item judged a discussion or an advisory changes the kind of its Mention in each Incident holding it.
KIND_DUE = ("SELECT DISTINCT i.address FROM mention AS m JOIN incident AS i ON i.id = m.incident WHERE m.source = {0}.source"
            " AND m.item = {0}.item AND i.address NOT IN (SELECT address FROM document_due)")
DOCUMENT_TRIGGERS = "BEGIN IMMEDIATE;\n" + "".join(
    f"DROP TRIGGER IF EXISTS due_{table}_{event.lower()};\n"
    f"CREATE TRIGGER due_{table}_{event.lower()} AFTER {event} ON {table} BEGIN\n"
    f"    INSERT INTO document_due (address) {(KIND_DUE if table == 'mention_kind' else OWN_DUE).format(row)};\nEND;\n"
    for table in DUE_TABLES for event, row in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD"))) + "COMMIT;\n"


class Tables:
    def __init__(self, store):
        self.db = store.db
        self.db.executescript(SCHEMA + sheets.TABLE + batch.TABLE)
        # Columns of tables made before them.
        for table, column, kind in (("summary", "same_as", "TEXT"),
                                    ("summary_document", "words", "TEXT NOT NULL DEFAULT '[]'"),
                                    ("summary_failure", "cut", "INTEGER NOT NULL DEFAULT 0"),
                                    ("summary_failure", "final", "INTEGER NOT NULL DEFAULT 0"),
                                    ("summary_failure", "draft", "TEXT"),
                                    ("summary_failure", "refused", "TEXT"),
                                    ("title_failure", "final", "INTEGER NOT NULL DEFAULT 0"),
                                    ("title_failure", "refused", "TEXT"),
                                    ("naming", "id", "INTEGER"),
                                    ("summary_asked", "draft", "TEXT")):
            if column not in columns(self.db, table):
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        self.db.execute("DROP TABLE IF EXISTS rating")  # the overlay before the one document
        self.db.executescript(DOCUMENT_TRIGGERS)

    def writing(self):
        """One short write transaction: all of it or nothing (the store's `writing`, on this connection)."""
        return writing(self.db)

    def unsummarized(self):
        """The Incidents the Processor holds, in the order of arrival, that have no stored Summary or are due one
        again, were not given up, whose pages are named and have each had their answer, and that have something to read; none while the
        Processor has no tables yet."""
        return unsummarized(self.db)

    def last_mark(self):
        """The number of the Processor's last mark of the kinds the Summarizer reads, kept or read and deleted: it
        moves with every change of an Incident and never goes back. None: no marks yet."""
        if not has_table(self.db, "mark"):
            return None
        return self.db.execute("SELECT max(n) FROM (SELECT max(n) AS n FROM mark WHERE what NOT IN (" + OF_PUBLISHER + ")"
                               " UNION ALL SELECT n FROM summary_mark_seen)", FOR_PUBLISHER).fetchone()[0]

    def documents(self, addresses=None):
        """{an address: its stored Summary} of those that have one; every stored Summary with no addresses given."""
        if addresses is None:
            return {address: json.loads(document) for address, document in
                    self.db.execute("SELECT address, document FROM summary_document")}
        return {address: json.loads(document) for address, document in self.db.execute(
            f"SELECT address, document FROM summary_document WHERE address IN ({', '.join('?' * len(addresses))})",
            addresses)}

    def rewrite(self, address, document):
        """A stored Summary changed in code (the recheck): its document only. Its `at` stays: the same Summary, so its
        per-CVE lines' rounds go on and a lines reply in flight still finds it."""
        with self.writing():
            self.db.execute("UPDATE summary_document SET document = ? WHERE address = ?",
                            (json.dumps(document, ensure_ascii=False), address))

    def untitled(self, count):
        """Up to `count` Incidents, in the order of arrival, whose Summary was given up for good, that have neither a
        Summary nor a quick title and have something to read: a kept record of one of their CVEs, a kept page text or
        the text of a Mention. Those whose titles were given up are not asked. One whose Summary is coming gets none:
        its title comes with its Summary; the Board shows it only once it has one, or is given up."""
        if not has_table(self.db, "incident"):
            return []
        return [address for address, in self.db.execute(
            "SELECT address FROM incident AS i WHERE address NOT IN (SELECT address FROM summary_document)"
            " AND address IN (SELECT address FROM summary_failure WHERE final)"
            " AND address NOT IN (SELECT address FROM quick_title)"
            " AND address NOT IN (SELECT address FROM title_failure WHERE final)"
            " AND " + READABLE + " ORDER BY id LIMIT ?", (count,))]

    def incidents(self):
        """Every Incident the Processor holds, in the order of arrival; none while it has no tables yet."""
        if not has_table(self.db, "incident"):
            return []
        return [address for address, in self.db.execute("SELECT address FROM incident ORDER BY id")]

    def kept_page(self, address):
        """Whether the Processor keeps a page under this very address."""
        return self.db.execute("SELECT 1 FROM page WHERE address = ?", (address,)).fetchone() is not None

    def unnamed(self):
        """The Incidents, in the order of arrival, that have pages to be named (UNNAMED)."""
        if not has_table(self.db, "incident"):
            return []
        return [address for address, in self.db.execute(f"SELECT address FROM incident AS i WHERE {UNNAMED} ORDER BY id")]

    def name(self, incident, addresses, cves):
        """Names for the Incident the addresses not named for it yet, and notes that it was looked at with the records
        of `cves` kept, in one transaction. Returns the addresses named now: none, and nothing is written, when no
        Incident is held at the address (dropped since its facts were read: a naming with no Incident's id would stay
        for another started there later)."""
        with self.writing():
            if not self.db.execute("SELECT 1 FROM incident WHERE address = ?", (incident,)).fetchone():
                return []
            self.db.execute("INSERT OR IGNORE INTO naming (incident, cve, id) VALUES (?, '', (SELECT id FROM incident"
                            " WHERE address = ?))", (incident, incident))
            self.db.executemany("INSERT OR IGNORE INTO naming (incident, cve) VALUES (?, ?)",
                                [(incident, cve) for cve in cves])
            new = [address for address in dict.fromkeys(addresses) if not self.db.execute(
                "SELECT 1 FROM named_for WHERE incident = ? AND address = ?", (incident, address)).fetchone()]
            self.db.executemany("INSERT INTO named_for (incident, address) VALUES (?, ?)", [(incident, a) for a in new])
            self.db.executemany("INSERT INTO named_page (address) VALUES (?)", [(a,) for a in new])
        return new

    def name_again(self):
        """Names again each page named for an Incident held back for it (one with no stored Summary, or due one
        again, and not given up) whose answer the Processor keeps no more (keep_days after it) and does not wait for,
        unless a naming of it is still to be read. Returns [(the Incident, the address)]."""
        if not has_table(self.db, "named_wait"):
            return []
        again = self.db.execute(
            "SELECT d.incident, d.address FROM named_for AS d JOIN incident AS i ON i.address = d.incident"
            " WHERE (d.incident NOT IN (SELECT address FROM summary_document)"
            " OR d.incident IN (SELECT address FROM summary_due))"
            " AND d.incident NOT IN (SELECT address FROM summary_failure WHERE final)"
            " AND d.address NOT IN (SELECT address FROM named_answer)"
            " AND d.address NOT IN (SELECT address FROM named_wait)"
            " AND NOT EXISTS (SELECT 1 FROM named_page AS p WHERE p.address = d.address AND p.n > coalesce((SELECT"
            " answer FROM position WHERE part = 'named'), 0)) ORDER BY i.id, d.address").fetchall()
        if again:
            with self.writing():
                self.db.executemany("INSERT INTO named_page (address) VALUES (?)",
                                    [(address,) for address in dict.fromkeys(address for _, address in again)])
        return again

    def keep_titles(self, documents, at):
        """Stores quick titles, {address: document}, in one transaction."""
        with self.writing():
            for address, document in documents.items():
                self.db.execute("INSERT OR REPLACE INTO quick_title (address, document, at) VALUES (?, ?, ?)",
                                (address, json.dumps(document, ensure_ascii=False), at))
                self.db.execute("DELETE FROM title_failure WHERE address = ?", (address,))

    def fail_titles(self, addresses, reason, at, max_tries, refused=None):
        """A try at these titles brought none: counted, given up at `max_tries`. `refused`: the item the reply gave."""
        with self.writing():
            for address in addresses:
                self.db.execute("INSERT INTO title_failure (address, tries, reason, at, final, refused) VALUES"
                                " (?, 1, ?, ?, ?, ?) ON CONFLICT (address) DO UPDATE SET tries = tries + 1,"
                                " reason = excluded.reason, at = excluded.at, final = tries + 1 >= ?,"
                                " refused = excluded.refused",
                                (address, reason, at, int(max_tries <= 1), refused, max_tries))

    def stored(self, address):
        """An Incident's stored Summary and the words kept with it; (None, []) with none."""
        row = self.db.execute("SELECT document, words FROM summary_document WHERE address = ?", (address,)).fetchone()
        return (json.loads(row[0]), json.loads(row[1])) if row else (None, [])

    def failure(self, address):
        """The refused tries of an Incident's Summary: {tries, reason, cut, final, draft}, or None."""
        row = self.db.execute("SELECT tries, reason, cut, final, draft FROM summary_failure WHERE address = ?",
                              (address,)).fetchone()
        return row and dict(zip(("tries", "reason", "cut", "final", "draft"), row[:4] + (row[4] and json.loads(row[4]),)))

    def refused(self, address):
        """The last refused try's reply as it came (`fail`'s `refused`), or None."""
        row = self.db.execute("SELECT refused FROM summary_failure WHERE address = ?", (address,)).fetchone()
        return row and row[0]

    def asked_now(self, address):
        """The request last started of this address was built of the Incident the Processor holds there now: not of
        one it dropped, put into another, or started again since (the Processor's id of the Incident tells)."""
        return bool(self.db.execute("SELECT 1 FROM summary_asked AS a JOIN incident AS i ON i.address = a.address"
                                    " AND i.id = a.incident WHERE a.address = ?", (address,)).fetchone())

    def asked_basis(self, address):
        """The basis the request last started of the address was built from, or None."""
        row = self.db.execute("SELECT basis FROM summary_asked WHERE address = ?", (address,)).fetchone()
        return row and json.loads(row[0])

    def keep(self, address, document, at, incident, product, same_as=None, words=(), woken=False, basis=None):
        """Stores a Summary with the words kept for it and writes its row for the Processor, in one transaction; its
        failure goes, and the basis its request was built from is its basis. Returns the row's number; None, and
        nothing is written, when the Incident its request was built of is not the one held now (read inside the
        write: the Processor works beside). `woken`: what is stored is the draft of an earlier try, so the Incident
        is looked at again, on the draft's own basis (`basis`) and the facts of now."""
        with self.writing():
            if not self.asked_now(address):
                return None
            if basis is not None:  # after the look, and the id as it was asked: never the id of the Incident held now
                self.db.execute("UPDATE summary_asked SET basis = ? WHERE address = ?",
                                (json.dumps(basis, ensure_ascii=False), address))
            before = self.db.execute("SELECT words FROM summary_document WHERE address = ?", (address,)).fetchone()
            # With the words kept before: they counted as the Incident's own text in this request, so its reply's
            # own words hold none of them, and the pages that wrote them may be gone from the input.
            words = dict.fromkeys(json.loads(before[0]) + list(words)) if before else words
            self.promote(address, not before)
            self.db.execute("INSERT INTO summary_document (address, document, at, words) VALUES (?, ?, ?, ?) ON"
                            " CONFLICT (address) DO UPDATE SET document = excluded.document, at = excluded.at,"
                            " words = excluded.words", (address, json.dumps(document, ensure_ascii=False), at,
                                                        json.dumps(list(words), ensure_ascii=False)))
            # A store from before the counter starts it at its highest row.
            self.db.execute("INSERT INTO summary_number (one, n) SELECT 1, coalesce(max(n), 0) + 1 FROM summary"
                            " WHERE true ON CONFLICT (one) DO UPDATE SET n = n + 1")
            self.db.execute("INSERT INTO summary (address, n, incident, product, same_as) VALUES (?, (SELECT"
                            " n FROM summary_number), ?, ?, ?) ON CONFLICT (address) DO UPDATE SET"
                            " n = excluded.n, incident = excluded.incident, product = excluded.product,"
                            " same_as = excluded.same_as", (address, int(incident), product, same_as))
            self.db.execute("DELETE FROM summary_failure WHERE address = ?", (address,))
            if woken:
                self.db.execute("INSERT OR IGNORE INTO summary_woken (address) VALUES (?)", (address,))
            return self.db.execute("SELECT n FROM summary WHERE address = ?", (address,)).fetchone()[0]

    def candidates(self, address, since, count, chars, offer=None):
        """The same event's candidates for an Incident's Summary: none when it holds a CVE; else up to `count` other
        Incidents on the Board with a stored Summary and no CVE, published at `since` or later, whose address is at
        most `chars` long, the newest first; then those with a CVE that `offer` picks ([(an address, its stored
        Summary's products, its platforms, whether it was started as a CVE)] of every Incident on the Board with a CVE
        and a stored Summary published at `since` or later, the newest first -> [(an address, its eligible names)]:
        `checks.offered` on the asker's input), each with its eligible names. Each (its address, its stored Summary).
        Read only."""
        if self.db.execute("SELECT 1 FROM incident_cve AS c JOIN incident AS i ON i.id = c.incident"
                           " WHERE i.address = ?", (address,)).fetchone():
            return []
        found = [(other, json.loads(document)) for other, document in self.db.execute(
            "SELECT i.address, d.document FROM incident AS i JOIN summary_document AS d ON d.address = i.address"
            " WHERE i.board AND i.address <> ? AND i.published >= ? AND length(i.address) <= ? AND NOT EXISTS"
            " (SELECT 1 FROM incident_cve AS c WHERE c.incident = i.id) ORDER BY i.published DESC, i.id DESC LIMIT ?",
            (address, since, chars, count))]
        if offer is None:
            return found
        # The products and platforms only: a week of CVE Incidents is thousands; the documents of the chosen few after.
        # Started as a CVE: told as the Processor tells it (`groups`).
        picked = offer([(other, json.loads(products or "[]"), json.loads(platforms or "[]"), bool(started))
                        for other, products, platforms, started in self.db.execute(
            "SELECT i.address, json_extract(d.document, '$.products'), json_extract(d.document, '$.platforms'),"
            " i.address LIKE 'CVE-%' FROM"
            " incident AS i JOIN summary_document AS d ON d.address = i.address WHERE i.board AND i.published >= ?"
            " AND EXISTS (SELECT 1 FROM incident_cve AS c WHERE c.incident = i.id) ORDER BY i.published DESC, i.id DESC",
            (since,))])
        documents = self.documents([other for other, _ in picked])
        return found + [(other, documents[other] | {"eligible": names}) for other, names in picked]

    def forget_gone(self):
        """The rows here of every Incident the Processor holds no more (dropped, or put into another) go, and those of
        an address started again as another Incident while they were kept (the Processor's id is not the one its
        basis was written of, or the one it was first looked at as), but the quick title of one `PLACED_AGAIN`, which
        is not asked twice; and the references read of a CVE no Incident holds. No write when none is gone. The
        addresses whose rows went."""
        if not has_table(self.db, "incident"):
            return []
        rows = " UNION ".join(f"SELECT {column} FROM {table}" for table, column in OF_INCIDENT)
        gone = [address for address, in self.db.execute(
            f"SELECT * FROM ({rows}) WHERE address NOT IN (SELECT address FROM incident)"
            " UNION SELECT b.address FROM summary_basis AS b JOIN incident AS i ON i.address = b.address"
            " WHERE i.id <> b.incident UNION SELECT a.address FROM summary_asked AS a JOIN incident AS i"
            " ON i.address = a.address WHERE i.id <> a.incident UNION SELECT g.incident FROM naming AS g"
            " JOIN incident AS i ON i.address = g.incident WHERE g.cve = '' AND g.id <> i.id")]
        unheld = self.db.execute("SELECT 1 FROM reference WHERE cve NOT IN (SELECT cve FROM incident_cve) LIMIT 1").fetchone()
        if not gone and not unheld:
            return []
        with self.writing():
            for table, column in OF_INCIDENT:
                self.db.execute(f"DELETE FROM {table} WHERE {column} IN (SELECT value FROM json_each(?))"
                                + (f" AND address NOT IN ({PLACED_AGAIN})" if table == "quick_title" else ""),
                                (json.dumps(gone),))
            self.db.execute("DELETE FROM reference WHERE cve NOT IN (SELECT cve FROM incident_cve)")
        return gone

    def prune_judging(self, before):
        """The rows of judging (`mention_kind`, `judge_failure`) older than `before` whose item is no Mention any more
        go, a judgment only once the Processor has read it (its `position` 'judged'). A row of an item still held
        stays: so a judged item is never judged again while held. No write when none goes."""
        if not has_table(self.db, "mention"):
            return
        unheld = "at < ? AND NOT EXISTS (SELECT 1 FROM mention AS m WHERE m.source = {0}.source AND m.item = {0}.item)"
        failures = unheld.format("judge_failure")
        kinds = (unheld.format("mention_kind")
                 + " AND n <= coalesce((SELECT answer FROM position WHERE part = 'judged'), 0)")  # the Processor's mark
        if self.db.execute(f"SELECT 1 FROM mention_kind WHERE {kinds} UNION ALL SELECT 1 FROM judge_failure WHERE"
                           f" {failures} LIMIT 1", (before, before)).fetchone():
            with self.writing():
                self.db.execute(f"DELETE FROM mention_kind WHERE {kinds}", (before,))
                self.db.execute(f"DELETE FROM judge_failure WHERE {failures}", (before,))

    def undue(self, address):
        """The Incident is due no more (`document_due`): called before its document is made."""
        if self.db.execute("SELECT 1 FROM document_due WHERE address = ?", (address,)).fetchone():
            with self.writing():
                self.db.execute("DELETE FROM document_due WHERE address = ?", (address,))

    def serve(self, address, document):
        """An Incident's document written when it changed, with the next number, in one transaction; nothing written
        when it did not change, or when the Processor holds no Incident there now. `document` None: it could not be
        made (the Processor holds none there, or it cannot be read now); one the Processor still holds is left due,
        so it is made once it can be. True when written."""
        if document is None:
            if self.db.execute("SELECT 1 FROM incident WHERE address = ?", (address,)).fetchone():
                with self.writing():
                    self.db.execute("INSERT OR IGNORE INTO document_due (address) VALUES (?)", (address,))
            return False
        text = json.dumps(document, ensure_ascii=False, sort_keys=True)
        row = self.db.execute("SELECT document FROM incident_document WHERE address = ?", (address,)).fetchone()
        if row and row[0] == text:
            return False
        with self.writing():
            if not self.db.execute("SELECT 1 FROM incident WHERE address = ?", (address,)).fetchone():
                return False
            self.db.execute("INSERT INTO document_number (one, n) VALUES (1, 1) ON CONFLICT (one) DO UPDATE SET n = n + 1")
            self.db.execute("INSERT INTO incident_document (address, n, document) VALUES (?, (SELECT n FROM"
                            " document_number), ?) ON CONFLICT (address) DO UPDATE SET n = excluded.n,"
                            " document = excluded.document", (address, text))
        return True

    def make(self, address, made):
        """An Incident's document as made before naming (`summary_made`), written when it changed. True when written."""
        text = json.dumps(made, ensure_ascii=False, sort_keys=True)
        row = self.db.execute("SELECT document FROM summary_made WHERE address = ?", (address,)).fetchone()
        if row and row[0] == text:
            return False
        with self.writing():
            self.db.execute("INSERT INTO summary_made (address, document) VALUES (?, ?) ON CONFLICT (address) DO UPDATE"
                            " SET document = excluded.document", (address, text))
        return True

    def made(self, address=None):
        """{an address: its document as made before naming}, of one address or of all."""
        rows = self.db.execute("SELECT address, document FROM summary_made" + (" WHERE address = ?" if address else ""),
                               (address,) if address else ())
        return {address: json.loads(document) for address, document in rows}

    def shown(self, address):
        """Whether the Incident is on the Processor's Board whatever its Summary says (`incident.shown`: a CVE's record, a
        listing as attacked, a notice's entry); True when the Processor holds no such Incident, so that nothing goes
        unchecked on a guess."""
        if not has_table(self.db, "incident"):
            return True
        row = self.db.execute("SELECT shown FROM incident WHERE address = ?", (address,)).fetchone()
        return row is None or bool(row[0])

    def on_board(self):
        """The addresses of the Incidents on the Processor's Board (`incident.board`): the ones the Publisher uploads.
        Empty before the Processor has made its tables."""
        if not has_table(self.db, "incident"):
            return set()
        return {address for (address,) in self.db.execute("SELECT address FROM incident WHERE board")}

    def keep_aliases(self, aliases):
        """The product table's aliases ({an id: the id kept}) in place of those kept, when they differ."""
        if dict(self.db.execute("SELECT id, kept FROM product_alias")) == aliases:
            return
        with self.writing():
            self.db.execute("DELETE FROM product_alias")
            self.db.executemany("INSERT INTO product_alias (id, kept) VALUES (?, ?)", sorted(aliases.items()))

    def due_documents(self):
        """The Incidents whose document is due (`document_due`), and those the Processor holds that have no document
        yet (new, or started again at their address)."""
        due = {address for address, in self.db.execute("SELECT address FROM document_due")}
        if has_table(self.db, "incident"):
            due |= {address for address, in self.db.execute(
                "SELECT address FROM incident WHERE address NOT IN (SELECT address FROM incident_document)")}
        return sorted(due)

    def quick(self, address):
        """An Incident's quick title, or None."""
        row = self.db.execute("SELECT document FROM quick_title WHERE address = ?", (address,)).fetchone()
        return json.loads(row[0]) if row else None

    def keep_advisory(self, address, found):
        if not found:
            return
        with self.writing():
            self.db.executemany(
                "INSERT INTO advisory_score (address, cve, cvss, version, source) VALUES (?, ?, ?, ?, ?) ON CONFLICT"
                " (address, cve) DO UPDATE SET cvss = excluded.cvss, version = excluded.version, source = excluded.source"
                " WHERE excluded.cvss > advisory_score.cvss",
                [(address, cve, s["cvss"], s["version"], s["source"]) for cve, s in found.items()])

    def references(self, read):
        """{a CVE: [(kind, address)]}: each CVE's references as now read, in place of those read before."""
        if not read:
            return
        with self.writing():
            for cve, found in read.items():
                self.db.execute("DELETE FROM reference WHERE cve = ?", (cve,))
                self.db.executemany("INSERT INTO reference (cve, address, kind) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                                    [(cve, address, kind) for kind, address in found])

    def fail(self, address, tries, reason, cut, final, at, draft=None, refused=None):
        """A refused try of an Incident's Summary, as the runner counted it. `draft`: a reply with only soft problems,
        in place of the one kept; none given, the one kept stays. `refused`: this try's reply as it came, in place of
        the one kept. False, and nothing is written, when the Incident its request was built of is not the one held
        now."""
        with self.writing():
            if not self.asked_now(address):
                return False
            self.db.execute("INSERT INTO summary_failure (address, tries, reason, at, cut, final, draft, refused)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (address) DO UPDATE SET tries = excluded.tries,"
                            " reason = excluded.reason, at = excluded.at, cut = excluded.cut, final = excluded.final,"
                            " draft = coalesce(excluded.draft, draft), refused = excluded.refused",
                            (address, tries, reason, at, int(cut), int(final),
                             draft and json.dumps(draft, ensure_ascii=False), refused))
            self.db.execute("UPDATE summary_asked SET draft = NULL WHERE address = ?", (address,))  # v3's: drafted anew
            return True

    def again(self, address):
        """Puts an Incident back on the line, so that it is asked for again as any due one: its failure goes, its tries
        and its give-up, and one with a stored Summary is due again, so that a changed prompt or check reaches it.
        True when there was a failure or a stored Summary. The stored Summary stays shown until a new one is stored:
        as in every re-summary (`landed`), a reply refused by a hard check never replaces it, and a soft draft is
        stored on the last try also over it. Its Summary is not counted toward `max_summaries` (`promote`)."""
        with self.writing():
            cleared = bool(self.db.execute("DELETE FROM summary_failure WHERE address = ?", (address,)).rowcount)
            if not self.db.execute("SELECT 1 FROM summary_document WHERE address = ?", (address,)).fetchone():
                return cleared
            self.db.execute("INSERT OR IGNORE INTO summary_due (address) VALUES (?)", (address,))
            # Kept in its basis too, which every look reads (`due.again`): a look that a mark of the Processor's wakes
            # meanwhile would else find nothing due and undo it. The basis of the Summary stored or held next has
            # none. A Summary stored with no basis gets one that holds the mark alone.
            self.db.execute("INSERT INTO summary_basis (address, incident, basis) SELECT address, id, ? FROM incident"
                            " WHERE address = ? ON CONFLICT (address) DO UPDATE SET"
                            " basis = json_set(basis, '$.again', json('true'))", (json.dumps({"again": True}), address))
            return True

    def retry(self, address):
        """A Summary given up is tried once more (`due.retry`): its give-up goes and its tries stay, so the one try asked
        is its last, and a refusal gives it up again past `max_tries`, never to be tried once more again. Its document
        still tells it given up until that try lands (`Summarizer.made_of`)."""
        with self.writing():
            self.db.execute("UPDATE summary_failure SET final = 0 WHERE address = ?", (address,))

    def hold(self, address):
        """A re-summary that failed keeps the sound stored Summary: its tries are forgotten, no failure is kept, and the
        triggers its request answered are spent (its basis is the stored Summary's, counted as `keep` counts). False,
        and nothing is written, when the Incident its request was built of is not the one held now."""
        with self.writing():
            if not self.asked_now(address):
                return False
            self.promote(address, False)
            self.db.execute("DELETE FROM summary_failure WHERE address = ?", (address,))
            return True

    def probe_at(self):
        """When the next probe is due while the budget is out; None while it is not."""
        row = self.db.execute("SELECT probe_at FROM summary_pause").fetchone()
        return row and row[0]

    def pause(self, probe_at):
        """The budget is out (or a probe failed): the next probe at `probe_at`."""
        with self.writing():
            self.db.execute("INSERT INTO summary_pause (one, probe_at) VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET"
                            " probe_at = excluded.probe_at", (probe_at,))

    def resume(self):
        with self.writing():
            self.db.execute("DELETE FROM summary_pause")

    def no_key(self, missing):
        """Whether this start has no API key, kept for the Publisher."""
        with self.writing():
            self.db.execute("INSERT OR IGNORE INTO summary_no_key (one) VALUES (1)" if missing
                            else "DELETE FROM summary_no_key")

    def errors_told(self, at):
        """The alert of the platform's errors in a row was sent at `at`."""
        with self.writing():
            self.db.execute("INSERT OR IGNORE INTO summary_errors_told (one, at) VALUES (1, ?)", (at,))

    def errors_over(self):
        """A reply came: True for the one caller that is to tell that the platform answers again (a row went)."""
        if self.db.execute("SELECT 1 FROM summary_errors_told").fetchone() is None:
            return False  # nearly always: no write
        with self.writing():
            return self.db.execute("DELETE FROM summary_errors_told").rowcount == 1

    # Due again: the marks, the looks and the basis.

    def wake(self):
        """Reads the Processor's marks after the place: their Incidents are woken, and the place moves past them, in
        one transaction. Returns how many marks were read, the Publisher's not counted (they wake nothing, and a look
        with none of its own is not logged)."""
        if not has_table(self.db, "mark"):
            return 0
        place = (self.db.execute("SELECT n FROM summary_place").fetchone() or (0,))[0]
        # One statement, so the place never passes a mark it did not read; a dropped Incident's marks are gone.
        marks = self.db.execute("SELECT m.n, i.address, m.what FROM mark AS m LEFT JOIN incident AS i"
                                " ON i.id = m.incident WHERE m.n > ? ORDER BY m.n", (place,)).fetchall()
        if not marks:
            return 0
        with self.writing():  # the Publisher's marks are read past: they wake nothing
            self.db.executemany("INSERT OR IGNORE INTO summary_woken (address) VALUES (?)",
                                [(address,) for _, address, what in marks
                                 if address is not None and what not in FOR_PUBLISHER])
            self.db.execute("INSERT INTO summary_place (one, n) VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET"
                            " n = excluded.n", (marks[-1][0],))
            own = [n for n, _, what in marks if what not in FOR_PUBLISHER]
            if own:
                self.db.execute("INSERT INTO summary_mark_seen (one, n) VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET"
                                " n = max(n, excluded.n)", (own[-1],))
        return sum(what not in FOR_PUBLISHER for _, _, what in marks)

    def clear_marks(self):
        """Deletes the Processor's marks every reader has taken: at or below the Summarizer's place and the Publisher's,
        of an Incident not waiting for its look. The Publisher reads every mark, so with no place of its own nothing
        goes: the table then grows as before. Both places are read again inside the write, so a mark the Processor
        adds meanwhile stays; with nothing to delete no write is begun. Returns how many went."""
        if not all(has_table(self.db, table)
                   for table in ("mark", "publish_place")):
            return 0
        if not self.db.execute("SELECT 1 FROM mark WHERE n <= ? AND " + MARK_TAKEN + " LIMIT 1",
                               (self.marks_taken(),)).fetchone():
            return 0
        with self.writing():
            bound = self.marks_taken()
            # The newest mark of its kinds below the bound is kept first: `last_mark` must not go back (a store whose
            # marks were read before `summary_mark_seen` was made has no row of it yet).
            self.db.execute("INSERT INTO summary_mark_seen (one, n) SELECT 1, newest FROM (SELECT max(n) AS newest FROM"
                            " mark WHERE n <= ? AND what NOT IN (" + OF_PUBLISHER + ")) WHERE newest IS NOT NULL"
                            " ON CONFLICT (one) DO UPDATE SET n = max(n, excluded.n)", (bound, *FOR_PUBLISHER))
            return self.db.execute("DELETE FROM mark WHERE n <= ? AND " + MARK_TAKEN, (bound,)).rowcount

    def marks_taken(self):
        """The highest mark both readers have passed: the lower of the Summarizer's place and the Publisher's (0: none)."""
        published = self.db.execute("SELECT n FROM publish_place WHERE part = ?", (MARKS,)).fetchone()
        place = self.db.execute("SELECT n FROM summary_place").fetchone()
        return min(published[0], place[0]) if published and place else 0

    def woken(self):
        return [address for address, in self.db.execute("SELECT address FROM summary_woken ORDER BY address")]

    def looked(self, address, due, named=()):
        """What the look at a woken Incident found, in one transaction: whether a Summary is due again. An Incident
        that turns due names again each page named for it whose answer's row the Processor no longer keeps
        (keep_days after the answer), but those `named` in this look: the Summary waits for its answer anew. Returns
        the addresses named again."""
        with self.writing():
            self.db.execute("DELETE FROM summary_woken WHERE address = ?", (address,))
            if not due:
                self.db.execute("DELETE FROM summary_due WHERE address = ?", (address,))
                return []
            if not self.db.execute("INSERT OR IGNORE INTO summary_due (address) VALUES (?)", (address,)).rowcount:
                return []
            again = [one for one, in self.db.execute(
                "SELECT address FROM named_for WHERE incident = ? AND address NOT IN (SELECT address FROM named_answer)"
                " AND address NOT IN (SELECT value FROM json_each(?)) ORDER BY address",
                (address, json.dumps(list(named))))]
            self.db.executemany("INSERT INTO named_page (address) VALUES (?)", [(one,) for one in again])
            return again

    def due_again(self, address):
        """A Summary of the Incident is due again and it is not given up: a re-summary will replace the stored one."""
        return bool(self.db.execute("SELECT 1 FROM summary_due WHERE address = ? AND address NOT IN (SELECT address"
                                    " FROM summary_failure WHERE final)", (address,)).fetchone())

    def merged(self, address):
        """The addresses that went into the Incident started as `address` (the Processor's `moved`)."""
        return [one for one, in self.db.execute("SELECT m.address FROM moved AS m JOIN incident AS i ON i.id ="
                                                " m.incident WHERE i.address = ? ORDER BY 1", (address,))]

    def basis(self, address):
        """The stored Summary's basis, or None."""
        row = self.db.execute("SELECT basis FROM summary_basis WHERE address = ?", (address,)).fetchone()
        return row and json.loads(row[0])

    def covered(self):
        """The addresses whose stored Summary has seen them attacked."""
        return {address for address, in self.db.execute(
            "SELECT address FROM summary_basis WHERE json_extract(basis, '$.attacked')")}

    def asked(self, address, basis, draft=None):
        """The basis a request of the Incident's Summary is built from, as it starts: made the stored Summary's when
        its reply is stored or held. A request lost at a stop is asked again and writes it anew. `draft`: the one kept
        (`kept_draft`), to be kept on."""
        with self.writing():
            self.db.execute("INSERT OR REPLACE INTO summary_asked (address, incident, basis, draft) SELECT ?, id, ?, ?"
                            " FROM incident WHERE address = ?",
                            (address, json.dumps(basis, ensure_ascii=False),
                             draft and json.dumps(draft, ensure_ascii=False), address))

    def keep_draft(self, address, draft):
        """The writer v3's draft of the request last started, kept while its mend is asked ({"of", "reply"},
        `bilingual_runner`), so that a stop then loses no paid draft. It goes in the write that stores what came of it:
        with the request's row (`promote`), or with a refused try (`fail`)."""
        with self.writing():
            self.db.execute("UPDATE summary_asked SET draft = ? WHERE address = ?",
                            (json.dumps(draft, ensure_ascii=False), address))

    def kept_draft(self, address):
        """The draft `keep_draft` kept, of the Incident held now, or None."""
        row = self.asked_now(address) and self.db.execute("SELECT draft FROM summary_asked WHERE address = ?",
                                                          (address,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def promote(self, address, first):
        """Inside a write: the asked basis becomes the stored Summary's, `n` one more when the Summary was due (the
        first, or due again), else at least 1. One named to `again` (the stored basis holds it) is not counted either:
        `max_summaries` bounds the rewrites the Summarizer starts by itself, and one named by hand, paid for
        knowingly, must not use them up."""
        row = self.db.execute("SELECT incident, basis FROM summary_asked WHERE address = ?", (address,)).fetchone()
        before = self.basis(address) or {}
        due = not before.get("again") and (
            first or self.db.execute("SELECT 1 FROM summary_due WHERE address = ?", (address,)).fetchone())
        if row:
            n = before.get("n", 0)
            self.db.execute("INSERT OR REPLACE INTO summary_basis (address, incident, basis) VALUES (?, ?, ?)",
                            (address, row[0], json.dumps(json.loads(row[1]) | {"n": n + 1 if due else max(n, 1)},
                                                         ensure_ascii=False)))
        self.db.execute("DELETE FROM summary_asked WHERE address = ?", (address,))
        self.db.execute("DELETE FROM summary_due WHERE address = ?", (address,))

    # A vendor's notice item judged.

    def unjudged(self, address, sources):
        """[(source, item, title, text)] of the Incident's Mentions from these Sources that have no judgment."""
        return self.db.execute(
            f"SELECT m.source, m.item, m.title, m.text FROM mention AS m JOIN incident AS i ON i.id = m.incident"
            f" WHERE i.address = ? AND m.source IN (SELECT value FROM json_each(?)) AND NOT EXISTS (SELECT 1 FROM"
            f" mention_kind AS k WHERE k.source = m.source AND k.item = m.item) ORDER BY m.source, m.item",
            (address, json.dumps(list(sources)))).fetchall()

    def judged(self, given, left, at, max_tries):
        """In one transaction: the judgments {(source, item): kind} written (never replaced: a new `n` would be a new
        request); a try of each item `left` {(source, item): reason}, and at `max_tries` it is an advisory. Returns
        [(source, item, tries, reason)] of those that fell back."""
        fell = []
        with self.writing():
            write = "INSERT INTO mention_kind (source, item, kind, at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING"
            self.db.executemany(write, [(source, item, kind, at) for (source, item), kind in given.items()])
            self.db.executemany("DELETE FROM judge_failure WHERE source = ? AND item = ?", list(given))
            for (source, item), reason in left.items():
                self.db.execute("INSERT INTO judge_failure (source, item, tries, reason, at) VALUES (?, ?, 1, ?, ?)"
                                " ON CONFLICT (source, item) DO UPDATE SET tries = tries + 1, reason = excluded.reason,"
                                " at = excluded.at", (source, item, reason, at))
                tries, = self.db.execute("SELECT tries FROM judge_failure WHERE source = ? AND item = ?",
                                         (source, item)).fetchone()
                if tries >= max_tries:
                    self.db.execute(write, (source, item, "advisory", at))
                    self.db.execute("DELETE FROM judge_failure WHERE source = ? AND item = ?", (source, item))
                    fell.append((source, item, tries, reason))
        return fell

    # A written item judged in passing.

    def written(self, address, sources):
        """[(source, item, title, text, the item's address, digest, kind, tries)] of the Incident's Mentions from these
        Sources, each with the digest of the text it was last judged, tried or found with nothing to show on for it,
        its judgment and its tries (None, None, None: never weighed)."""
        return self.db.execute(
            "SELECT m.source, m.item, m.title, m.text, m.address, p.digest, p.kind, p.tries FROM mention AS m JOIN"
            " incident AS i ON i.id = m.incident LEFT JOIN mention_passing AS p ON p.address = i.address"
            " AND p.source = m.source AND p.item = m.item WHERE i.address = ? AND m.source IN (SELECT value FROM"
            " json_each(?)) ORDER BY m.source, m.item", (address, json.dumps(list(sources)))).fetchall()

    def unshown(self, address, source, item, digest, reason, at):
        """The pair is not asked on the text of `digest` (nothing to show, `passing.shown`, or its item is the
        Incident): no judgment and no try, read as today; kept only so that the log says it once for this text."""
        with self.writing():
            self.db.execute("INSERT INTO mention_passing (address, source, item, digest, kind, tries, reason, at)"
                            " VALUES (?, ?, ?, ?, NULL, 0, ?, ?) ON CONFLICT (address, source, item) DO UPDATE SET"
                            " digest = excluded.digest, kind = NULL, tries = 0, reason = excluded.reason,"
                            " at = excluded.at", (address, source, item, digest, reason, at))

    def weighed(self, address, source, item, digest, kind, reason, at, max_tries):
        """In one transaction: the pair's judgment `kind` on the text of `digest`; or, with none, a try (`reason`),
        counted from one again on another text, and at `max_tries` it is about (today's). The tries when it fell back
        so, else None."""
        key, of = (address, source, item), "WHERE address = ? AND source = ? AND item = ?"
        with self.writing():
            # In DO UPDATE every column named alone is the row's before the update: `tries` counts on the same text.
            self.db.execute("INSERT INTO mention_passing (address, source, item, digest, kind, tries, reason, at)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (address, source, item) DO UPDATE SET"
                            " kind = excluded.kind, reason = excluded.reason, at = excluded.at,"
                            " digest = excluded.digest, tries = CASE WHEN digest = excluded.digest"
                            " THEN tries + excluded.tries ELSE excluded.tries END",
                            (*key, digest, kind, int(kind is None), reason, at))
            # A page judged in passing raises no score by its kept sheet any more. Not by a trigger: an upsert's
            # ON CONFLICT would rule the trigger's OR IGNORE too, and an address already due would fail it.
            self.db.execute("INSERT OR IGNORE INTO document_due (address) VALUES (?)", (address,))
            tries, = self.db.execute(f"SELECT tries FROM mention_passing {of}", key).fetchone()
            if kind is None and tries >= max_tries:
                self.db.execute(f"UPDATE mention_passing SET kind = 'about' {of}", key)
                return tries
        return None
