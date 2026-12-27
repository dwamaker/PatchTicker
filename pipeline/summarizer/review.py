"""A Summary that passed every check, not on its last try, is read once more by the model before it is stored. The
reviewer sees only the Summary (its CVE ids, its language-free fields and both languages' text), never the input: it
judges whether the entry agrees with itself. A "high" finding is a soft problem: a try with the draft kept. It also
gives the day of a reported attack (`event_date`) and, when the attack decision left it open, whether attacks happened
(`attacks_happened`), both stored with the Summary. A review that cannot be asked, fails, or gives an unreadable or
cut reply stores the Summary unreviewed and costs no try.

The pure parts first."""

import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from pipeline.store import stamp
from pipeline.summarizer import checks, soft
from pipeline.summarizer import model as models
from pipeline.summarizer.sheets import usage

TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "review.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "review.schema.json").read_text("utf-8"))
ATTACKS_QUESTION = (TEXTS / "review_attacks.txt").read_text("utf-8")
ATTACKS_SCHEMA = SCHEMA | {"properties": SCHEMA["properties"] | {"attacks_happened": {"type": "boolean"}},
                           "required": [*SCHEMA["required"], "attacks_happened"]}
REASON = "the review found"  # the retry note's sentence keys on it (texts/retry.json)
SEVERITIES = ("high", "low")
EVENT_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
SHARED = ("fixed", "fixes", "products", "exploited", "stopgap")  # the language-free fields the reviewer sees
def entry(summary, cves):
    """The reviewer's whole input: the CVE ids, the language-free fields and both languages' text, as JSON."""
    shared = {k: summary.get(k) for k in SHARED if k in summary}
    langs = {lang: {k: v for k, v in summary[lang].items() if k != "names"} for lang in ("ko", "en")}
    return "\n".join([f"CVE ids ({len(cves)}): {', '.join(cves) or 'none'}",
                      f"Language-free fields: {json.dumps(shared, ensure_ascii=False)}",
                      f"ko: {json.dumps(langs['ko'], ensure_ascii=False)}",
                      f"en: {json.dumps(langs['en'], ensure_ascii=False)}"])


def asks_attacks(summary):
    """Wording the pattern misses, or a reply that takes down a stored attack with its source."""
    return bool(summary.get("exploited_unconfirmed") or summary.get("exploited_disputed"))


def fitted(summary, cves, max_chars):
    """The entry, without its per-CVE lines when it is past `max_chars`, or None when it is past it even then."""
    said = entry(summary, cves)
    if len(said) > max_chars:
        said = entry(summary | {lang: summary[lang] | {"cve_lines": []} for lang in ("ko", "en")}, cves)
    return said if len(said) <= max_chars else None


def text(summary, cves, max_chars):
    """The entry as `fitted` gives it, or None (stored unreviewed); the attacks question after it when asked."""
    said = fitted(summary, cves, max_chars)
    return said and said + (f"\n\n{ATTACKS_QUESTION}" if asks_attacks(summary) else "")


def schema(summary):
    return ATTACKS_SCHEMA if asks_attacks(summary) else SCHEMA


def data(reply):
    """The reply's JSON object, or None when it was cut off or cannot be read."""
    if reply.stop != "end_turn":
        return None
    try:
        found = json.loads(reply.text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def event_date(reply):
    """The reviewer's event_date when it is a real YYYY-MM-DD day, else ""."""
    day = (data(reply) or {}).get("event_date")
    if isinstance(day, str) and EVENT_DATE.fullmatch(day.strip()):
        try:
            datetime.strptime(day.strip(), "%Y-%m-%d")
            return day.strip()
        except ValueError:
            pass
    return ""


def attacks_happened(reply):
    """The reviewer's answer to the attacks question: True or False; None for a cut-off or unreadable reply or none."""
    answer = (data(reply) or {}).get("attacks_happened")
    return answer if isinstance(answer, bool) else None


def flat(said):
    return re.sub(r"\s+", " ", str(said)).strip().strip("\"'“”「」").strip()


def values(value):
    """Every value in the Summary as text, so a quote is looked up in what the reader sees."""
    if isinstance(value, dict):
        return [s for v in value.values() for s in values(v)]
    if isinstance(value, list):
        return [s for v in value for s in values(v)]
    return [json.dumps(value) if isinstance(value, bool) else str(value)]


def findings(reply, summary):
    """The reviewer's findings whose quotes are found in the entry; [] for an unreadable or cut-off reply. A quote the
    entry does not contain is a finding the reviewer made up, so it is dropped."""
    items = (data(reply) or {}).get("findings")
    haystack = flat("\n".join(values(summary)))
    found = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("severity") not in SEVERITIES \
                or not all(isinstance(item.get(key), str) for key in ("field", "lang", "problem")):
            continue
        quote = flat(item.get("quote", ""))
        if quote and quote in haystack and isinstance(item.get("against", ""), str):
            found.append(item)
    return found


def reason(found, numbers, head=REASON):
    """The retry reason for the high findings ("" when none): `head`, then each finding's field, language, problem
    (`review_problem_chars` of it) and the two quotes (`review_quote_chars` of each), joined by " | " ("; " stays
    between soft problems), as many whole findings as fit in `reason_chars`, never one cut mid-quote (the first
    always, cut to it)."""
    most, quoted, said_most = numbers["reason_chars"], numbers["review_quote_chars"], numbers["review_problem_chars"]
    high = [f for f in found if f.get("severity") == "high"]
    if not high:
        return ""

    def cut(said, room):
        said = flat(said).replace("; ", ", ")
        return said if len(said) <= room else said[:room - 1] + "…"

    parts = [f"{f['field']} ({f['lang']}): {cut(f['problem'], said_most).rstrip('.')}: \"{cut(f['quote'], quoted)}\""
             + (f" vs \"{cut(f['against'], quoted)}\"" if flat(f.get("against", "")) else "") for f in high]
    said = f"{head}: {parts[0]}"
    said = said if len(said) <= most else said[:most - 1] + "…"
    for part in parts[1:]:
        if len(said) + 3 + len(part) > most:
            break
        said += f" | {part}"
    return said


def update_out(finding, summary):
    """A finding that the summary's "the same update also fixes" contradicts the mitigation's "no source names a fixed
    version", while that mitigation names an update to apply: the soft check's own case, which it lets through."""
    if summary["fixed"] or summary["fixes"] or not soft.UPDATE_OUT_RE.search(summary["en"]["mitigation"]):
        return False
    quote, against = (re.sub(r"\s+", " ", finding.get(k) or "").strip() for k in ("quote", "against"))
    says_fixes = [s for lang in ("ko", "en") for s in re.split(r"(?<=[.!?])\s+", summary[lang]["summary"])
                  if re.search(r"고치|고칩|고쳐|\bfix(?:es|ed)?\b", s, re.I)]
    return bool(quote and any(quote in s for s in says_fixes) and re.search(r"출처|\bsources?\b", against, re.I)
                and any(against in summary[lang]["mitigation"] for lang in ("ko", "en")))


TOKENS = ("input", "output", "cache_read", "cache_written", "seconds")  # a request's own, on its line once


def start(summarizer, address, checked, checking, line, flight):
    """True, and the Incident waits for it in flight (`flight`: what its Summary's request kept there). False with
    `review` off, or when the Summary is too large to review or the budget is out (all model work paused; `line` then
    says it is stored unreviewed): it is stored as it is."""
    settings = summarizer.settings
    if checking.unseen and checked.summary["incident"] is False:  # off the Board: no one reads its text (`checks.summary`)
        line["unreviewed"] = "not an Incident, off the Board"
        return False
    if not settings.review:
        return False
    if summarizer.tables.probe_at() is not None:
        line["unreviewed"] = "the budget is out"
        return False
    said = text(checked.summary, checks.input_cves(checking.text), settings.number("review_max_chars"))
    if said is None:
        line["unreviewed"] = "too large to review"
        return False
    return send(summarizer, address, checked, line, flight, models.Request(
        "review", address, settings.model, settings.effort, settings.number("max_tokens"),
        settings.number("request_timeout_seconds"), ((INSTRUCTIONS, True),), schema(checked.summary), said))


def send(summarizer, address, checked, line, flight, request):
    """A review's request started: True, and the Incident waits for it in flight."""
    summarizer.flying[address] = flight
    if any(key in line for key in TOKENS):  # none once a review before this one has written the Summary's line
        summarizer.to_review(line | {"outcome": "to review"})
    held = {key: value for key, value in line.items() if key not in TOKENS}  # the stored line, when it comes, has none
    summarizer.reviewing[address] = (checked, held, summarizer.clock())
    summarizer.model.start(request)
    return True


def landed(summarizer, request, reply):
    """What came of a review: a high finding costs the Summary's try with the draft kept. A failed request stores it
    unreviewed; it is the platform's failure as any other's (a budget error pauses)."""
    address = request.incident
    flight = summarizer.flying.pop(address)
    _, candidates, checking, failure = flight
    checked, line, started = summarizer.reviewing.pop(address)
    now = summarizer.clock()
    if isinstance(reply, models.Failed):
        summarizer.failed(request, reply, started)
    if not summarizer.tables.asked_now(address):  # dropped, put into another or started again while it was reviewed
        summarizer.trail.write(line | {"outcome": "dropped"})
        return True

    def store():
        return summarizer.keep(address, checked, checking, candidates, line, now)

    if isinstance(reply, models.Failed):
        line["unreviewed"] = summarizer.cut(f"the {request.kind} failed: {reply}")
        return store()
    summarizer.answered()  # a reply came: the errors in a row end
    summary = checked.summary
    paid = {"at": stamp(now), "request": request.kind, "incident": address, "model": request.model,
            **usage(reply), "seconds": round(now - started, 3)}
    try:
        found = [f for f in findings(reply, summary) if not update_out(f, summary)]
        day = event_date(reply)
        if day:  # none given keeps the stored Summary's day as it is stored (`repairs.settle`)
            summary["event_date"] = day
        asking = asks_attacks(summary)
        if asking:  # read and dropped as the Summary is stored (`repairs.settle`)
            summary["attacks_happened"] = attacks_happened(reply)
        told = {"event_date": day} | ({"attacks_happened": summary["attacks_happened"]} if asking else {})
        why = reason(found, summarizer.settings.numbers)
    except (sqlite3.Error, OSError):
        raise
    except Exception as error:  # a reply the code did not foresee: stored without it (as a review that failed)
        line["unreviewed"] = summarizer.cut(checks.unforeseen(error))
        summarizer.trail.write(paid | {"outcome": "error", "reason": line["unreviewed"]})  # the reply was paid for
        return store()
    summarizer.trail.write(paid | {"outcome": "unreadable" if data(reply) is None else "reviewed",
                                   "findings": len(found)} | told)
    if not why:
        return store()
    tries = failure["tries"] + 1
    kept = summarizer.tables.fail(address, tries, why, failure["cut"], False, now,
                                  summarizer.draft(address, summary, checked.words, why, candidates))
    summarizer.trail.write(line | ({"outcome": "refused", "soft": True, "tries": tries, "reason": why}
                                   if kept else {"outcome": "dropped"}))
    summarizer.rank_refused(address, now) if kept else None
    return True
