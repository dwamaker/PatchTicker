"""Per-CVE lines past a group Summary's own: which CVEs still need one, the request for them, the checks of a line, and
the rounds. They go by Message Batch (`batch_lines`, `batch.Batches.lines`), or asked directly with it off (`work`).

A group's Summary writes lines for its first `cves_in_full` CVEs. The rest, and any its reply left out, are asked
`lines_per_request` CVEs a request; all of an Incident's at once are one round, at most `lines_rounds` rounds per
stored Summary (a new Summary starts again). A bad line is dropped, never the rest, and its CVE asked in the next
round. No lines are asked while the Incident waits for a re-summary: a new Summary replaces them."""

import json
from pathlib import Path

from pipeline import inputs
from pipeline.settings import DAY
from pipeline.store import has_table, stamp
from pipeline.summarizer import checks
from pipeline.summarizer import model as models
from pipeline.summarizer.sheets import usage
from pipeline.summarizer.numbers import en_numbers, en_words, ko_numbers, number_words, numbers, word_numbers
from pipeline.summarizer.soft import INFORMAL, INFORMAL_RE  # one copy: the soft checks'

TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "lines.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "lines.schema.json").read_text("utf-8"))
HEAD = "CVE lines to write for Incident:"


def have(document):
    """The CVEs with a line in both languages."""
    return ({one.get("cve") for one in document["ko"].get("cve_lines") or [] if isinstance(one, dict)}
            & {one.get("cve") for one in document["en"].get("cve_lines") or [] if isinstance(one, dict)})


def missing(facts, document):
    """The CVEs of a group, in the order it took them, that have no line in both languages and have a description of
    their own; [] for one CVE. A stored Summary from before its lines has none."""
    if len(facts.cves) < 2:
        return []
    got = have(document)
    return [cve for cve in facts.cves if cve not in got and inputs.description(facts, cve)]


def pending(summarizer, facts, document):
    """Whether a line of this stored Summary's is still to come: a CVE lacks one, and a round is left (a round is spent
    when its reply lands, so one waiting in a batch counts). The document says so (`document.LINES_PENDING`), and the
    site at each such CVE: "조건 대기중입니다", never of a line nothing asks for any more."""
    settings = summarizer.settings
    if not missing(facts, document) or facts.first_seen < summarizer.clock() - settings.number("lines_days") * DAY:
        return False
    row = summarizer.store.db.execute("SELECT r.rounds FROM cve_lines_round AS r JOIN summary_document AS d ON d.address ="
                                      " r.address AND d.at = r.at WHERE r.address = ?", (facts.address,)).fetchone()
    return (row[0] if row else 0) < settings.number("lines_rounds")


def text(facts, cves):
    """The input of a lines request: each CVE as an "Other CVEs" line of a Summary's input is, its score and vector (who
    the attacker must already be) with its description."""
    return "\n".join([f"{HEAD} {facts.address}", f"Products: {', '.join(facts.products) or 'unknown'}",
                      *(f"{inputs.scored(cve, facts.scores.get(cve))}: {inputs.description(facts, cve)}" for cve in cves)])


def add(document, reply, asked, facts, own):
    """The stored Summary with each good line of the reply added, in the Incident's order; (that document, what was
    dropped and why, the asked CVEs still without a line). A line is dropped, never the rest, when it is malformed,
    names a CVE not asked or one that has a line, holds a CVE ID, a number its CVE's own description lacks, Korean and
    English whole numbers that differ, a word in another script, or Korean in 해요 style. `checks.Refused` when the
    reply is unreadable."""
    try:
        items = json.loads(reply.text)["lines"]
        if not isinstance(items, list):
            raise TypeError(f"lines is a {type(items).__name__}")
    except (ValueError, KeyError, TypeError) as error:
        raise checks.Refused(f"malformed reply: {error!r}", cut=reply.stop == "max_tokens") from None
    document = document | {lang: document[lang] | {"cve_lines": list(document[lang].get("cve_lines") or [])}
                           for lang in ("ko", "en")}
    got, dropped = have(document), []
    for item in items:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in ("cve", "ko", "en")):
            dropped.append("malformed")
            continue
        cve, ko, en = item["cve"], ko_numbers(item["ko"]), en_words(item["en"])
        own_description = inputs.description(facts, cve)
        unknown = (ko | en) - numbers(own_description) - number_words(own_description)
        # Only a Korean digit the English line spells matches ("8바이트" / "eight-byte"); never the other way round. A
        # number beside a word of `word_numbers` in the other language matches either way ("3차원" / "3D", 12-03).
        en_cmp = en_numbers(item["en"])
        differ = ({t for t in ko ^ en_cmp if "." not in t} - (ko & (number_words(item["en"]) | word_numbers(item["en"])))
                  - (en_cmp & word_numbers(item["ko"])))
        reason = ("not asked" if cve not in asked else "already has one" if cve in got
                  else "CVE ID inside" if inputs.CVE_ID.search(item["ko"] + item["en"])
                  else f"numbers not in its description {sorted(unknown)}" if unknown
                  else f"ko/en numbers differ {sorted(differ)}" if differ
                  else checks.stray_script(own, {lang: {"cve_lines": [{"text": item[lang]}]} for lang in ("ko", "en")})
                  or (INFORMAL if INFORMAL_RE.search(item["ko"]) else ""))
        if reason:
            dropped.append(f"{cve}: {reason}")
            continue
        got.add(cve)
        for lang in ("ko", "en"):  # in place of a line it had in one language only
            document[lang]["cve_lines"] = [one for one in document[lang]["cve_lines"] if one.get("cve") != cve]
            document[lang]["cve_lines"].append({"cve": cve, "text": item[lang]})
    order = {cve: n for n, cve in enumerate(facts.order)}  # the order the Summary's own lines follow
    for lang in ("ko", "en"):
        document[lang]["cve_lines"].sort(key=lambda one: order.get(one.get("cve"), len(order)))
    return document, dropped, [cve for cve in asked if cve not in got]


def waits(summarizer, address):
    """The Incident waits for a re-summary, which replaces its lines: its request is in flight, or a refused try of it
    waits for the next, or a Summary is due again and not given up."""
    failure = summarizer.tables.failure(address)
    return (address in summarizer.flying or bool(failure and not failure["final"])
            or summarizer.tables.due_again(address))


def work(summarizer, skip=()):
    """Asks one round of per-CVE lines: of the first Incident, in the order of arrival, first seen within
    `lines_days`, whose stored group Summary lacks lines, has rounds left and waits for no re-summary. True when it
    asked."""
    for one in due(summarizer, skip):
        ask(summarizer, *one)
        return True
    return False


def due(summarizer, skip=()):
    """Each Incident, in the order of arrival, first seen within `lines_days`, whose stored group Summary lacks lines,
    has rounds left and waits for no re-summary: (its facts, its stored Summary's `at`, the CVEs that lack a line,
    its own text). One whose every CVE has its line is marked done on the way.
    `skip`: the addresses passed over before anything of them is read (a batch's: its lines are pending)."""
    settings, tables, db = summarizer.settings, summarizer.tables, summarizer.store.db
    if not has_table(db, "incident_cve"):
        return
    rows = db.execute(
        "SELECT d.address, d.at FROM summary_document AS d JOIN incident AS i ON i.address = d.address"
        " LEFT JOIN cve_lines_round AS r ON r.address = d.address AND r.at = d.at WHERE coalesce(r.rounds, 0) < ?"
        " AND coalesce(r.done, 0) <> (SELECT count(*) FROM incident_cve AS c WHERE c.incident = i.id)"
        " AND i.first_seen >= ? AND (SELECT count(*) FROM incident_cve AS c"
        " WHERE c.incident = i.id) > 1 ORDER BY i.id",
        (settings.number("lines_rounds"), summarizer.clock() - settings.number("lines_days") * DAY)).fetchall()
    for address, at in rows:
        if address in skip or waits(summarizer, address):
            continue
        facts = summarizer.facts(address)
        if facts is None:  # dropped by the Processor a moment ago
            continue
        document, words = tables.stored(address)
        cves = missing(facts, document)
        if cves:
            yield facts, at, cves, checks.own_text(facts, words)
            continue
        if set(facts.cves) <= have(document):  # every CVE has its line: not looked at again while it holds these
            with tables.writing():  # `done`: how many CVEs it held then (one that joins has its line asked)
                db.execute("INSERT INTO cve_lines_round (address, at, done) VALUES (?, ?, (SELECT count(*) FROM"
                           " incident_cve AS c JOIN incident AS i ON i.id = c.incident WHERE i.address = ?)) ON CONFLICT"
                           " (address) DO UPDATE SET rounds = CASE WHEN at = excluded.at THEN rounds ELSE 0 END,"
                           " at = excluded.at, done = excluded.done", (address, at, address))
        # Else a CVE with no description yet waits for its record: looked at again (a shortcut: every idle look reads
        # it once more).


def chunks(summarizer, cves):
    """A round's CVEs, `lines_per_request` a request."""
    per = summarizer.settings.number("lines_per_request")
    return [cves[n:n + per] for n in range(0, len(cves), per)]


def request(summarizer, facts, chunk):
    """The request of these CVEs' lines, with a group's reply limit (thirty lines and the thinking before them came to
    18,335 tokens at most over 37 requests, 12-21)."""
    settings = summarizer.settings
    return models.Request("lines", facts.address, settings.model, settings.effort,
                          settings.number("max_tokens_group"),
                          settings.number("request_timeout_seconds"), ((INSTRUCTIONS, False),), SCHEMA,
                          text(facts, chunk))


def ask(summarizer, facts, at, cves, own):
    """A round: `lines_per_request` CVEs a request, each reply's good lines added to the stored Summary `at` in a short
    transaction of its own. The round is spent with the first reply that came, in its transaction, so that a restart
    never asks it again; a request too long for the platform is a reply that brought none. Any other error of the
    platform spends no round: it ends the round and is waited out as any (`failed`), and the round is asked again
    after the wait."""
    spent = False
    for chunk in chunks(summarizer, cves):
        asking = request(summarizer, facts, chunk)
        asked = summarizer.clock()
        try:
            reply, reason = summarizer.ask(asking), ""
        except models.Failed as error:
            if not error.too_long:
                summarizer.failed(asking, error, asked)
                return
            reply, reason = None, f"request rejected: {error}"
        take(summarizer, facts, at, chunk, own, reply, reason, asked, spent)
        spent = True


def take(summarizer, facts, at, chunk, own, reply, reason, asked, spent, forget=None):
    """What came of a request of lines (`reply` None: refused as too long, for `reason`): its good lines added to the
    stored Summary `at`, the round spent unless `spent` already, in one short transaction; its log line. `forget`: of
    a batch's request, its (batch, custom id): it goes from the store in the same transaction."""
    tables, db = summarizer.tables, summarizer.store.db
    now = summarizer.clock()
    line = {"at": stamp(now), "request": "lines", "incident": facts.address, "model": summarizer.settings.model}
    document = None
    if reply is not None:
        summarizer.answered()
        line |= usage(reply)
        row = db.execute("SELECT document FROM summary_document WHERE address = ? AND at = ?",
                         (facts.address, at)).fetchone()
        try:
            if row is None:  # replaced or gone meanwhile: its lines are the next Summary's
                raise checks.Refused("the Summary changed meanwhile")
            document, dropped, left = add(json.loads(row[0]), reply, chunk, facts, own)
        except checks.Refused as error:
            reason = str(error)
        except Exception as error:  # what no check foresaw: its round is spent, as a refused reply's
            reason = checks.unforeseen(error)
        else:
            line |= {"outcome": "stored", "stored": len(chunk) - len(left), "dropped": dropped, "left_out": left}
    line["seconds"] = round(now - asked, 3)
    if document is None:
        line |= {"outcome": "refused", "reason": summarizer.cut(reason)}
    with tables.writing():
        if forget:
            db.execute("DELETE FROM summary_batch WHERE batch = ? AND custom = ?", forget)
        if not spent:
            db.execute("INSERT INTO cve_lines_round (address, at, rounds) VALUES (?, ?, 1) ON CONFLICT (address) DO"
                       " UPDATE SET rounds = CASE WHEN at = excluded.at THEN rounds + 1 ELSE 1 END, at = excluded.at,"
                       " done = 0", (facts.address, at))
        if document is not None:
            db.execute("UPDATE summary_document SET document = ? WHERE address = ? AND at = ?",
                       (json.dumps(document, ensure_ascii=False), facts.address, at))
    summarizer.trail.write(line)
