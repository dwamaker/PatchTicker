"""The writer "v3" in the Summarizer's loop (`summary_writer`): the way of one Summary from its input to what `keep`
stores. The rules are `bilingual`'s and `bilingual_document`'s; the loop, the tries, the store and the log the runner's.

`start` asks one draft. `draft_landed`, called by `Summarizer.landed` where today's reply is checked, gives its
Summary, or sends the draft back once with the faults code found (`mend`). No review, no soft check, no second mend:
what code still finds is stored and logged, but text in another script, which refuses the try. While the platform
fails its mend it waits (`ask_waiting`)."""

import dataclasses
import hashlib
import re
import sqlite3
from dataclasses import dataclass

from pipeline import inputs
from pipeline.store import stamp
from pipeline.summarizer import bilingual, bilingual_document, checks, prepared, repairs
from pipeline.summarizer import model as models
from pipeline.summarizer.review import TOKENS
from pipeline.summarizer.sheets import usage

AS_RECEIVED = "(as received) "  # before a malformed record's JSON: no JSON object any more, so it is sent and not read


@dataclass(frozen=True)
class Written:
    """What a v3 request in flight is read with, beside its flight (`Summarizer.flying`)."""
    given: bilingual.Given
    facts: object             # the `reading.Facts` the input was made of
    request: models.Request   # the draft's
    # Of a mend in flight or waiting (`Summarizer.waiting`):
    made: dict = None         # the draft's entry
    faults: tuple = ()        # and its `faults_of`
    line: dict = None         # the Summary's log line, when it comes
    started: float = 0
    first: float = 0          # when its mend was first asked; 0: not yet
    failed: int = 0           # the platform's errors on it
    why: str = ""             # it has no mend: the last of them, or the budget


def start(summarizer, address, facts, text, flight, kept):
    """Starts the Summary's draft. `text`: the input, with none of today's notes; `flight`: what `Summarizer.flying` is
    to hold; `kept`: the draft whose mend a stop cut off (`Tables.kept_draft`), or None: that mend is asked again when
    the draft would be asked with the same words now. An input nothing can read is a refused try."""
    settings, now = summarizer.settings, summarizer.clock()
    line = {"at": stamp(now), "request": "summary", "incident": address, "model": settings.model}
    try:
        given = gathered(summarizer, address, text)
    except Exception as error:
        return summarizer.refused(address, checks.Refused(checks.unforeseen(error)), None, line, flight, now)
    candidates = inputs.same_event(flight[1].items(), settings.numbers)
    request = models.Request("summary", address, settings.model, settings.effort_v3, settings.number("max_tokens_v3"),
                             settings.number("request_timeout_seconds_v3"), ((bilingual.LABELLED_SYSTEM, True),),
                             bilingual.LABELLED_SCHEMA, "\n\n".join(part for part in (given.text, candidates) if part))
    written = Written(given, facts, request)
    if kept and kept["of"] == asked_with(request):
        try:
            made, faults = entry(kept["reply"], "end_turn", given, flight[2])
        except Exception:  # its rules changed since: drafted anew
            faults = []
        if bilingual.to_mend(faults):
            mend(summarizer, address, dataclasses.replace(written, made=made, faults=faults, line=line), flight)
            return True
    summarizer.flying[address], summarizer.bilingual[address] = flight, written
    summarizer.model.start(request)
    return True


def asked_with(request):
    """What tells a draft's request from one asked otherwise."""
    words = repr((request.model, request.effort, request.system, request.text))
    return hashlib.sha256(words.encode("utf-8", "replace")).hexdigest()


# ---- the input

def gathered(summarizer, address, text):
    """`bilingual.gather` with the mechanical cut. An input it cannot read, a malformed record's nearly always, is said
    in the log; then the records it fails on are sent as they came and only the rest is prepared; should that fail too,
    every record is, and nothing is cut."""
    numbers = summarizer.settings.numbers

    def gather(records, prepare=lambda clean: prepared.laid_out(prepared.read(clean))):
        return bilingual.gather(as_received(text, records) if records else text, numbers, prepare)

    def fails(records):
        try:
            gather(records)
        except Exception:
            return True
    try:
        return gather(())
    except Exception as error:
        every = {item[2] for item in prepared.parse(text) if item[0] == "record"}
        bad = {cve for cve in every if fails(every - {cve})} or every  # one alone read, the others as they came
        summarizer.trail.write({"at": stamp(summarizer.clock()), "incident": address, "outcome": "malformed input",
                                "reason": summarizer.cut(f"{type(error).__name__}: {error}"), "records": sorted(bad)})
        return gather(every, None) if fails(bad) else gather(bad)


def as_received(text, records):
    """The input with the records of these CVEs left as they came, none read as one."""
    return prepared.joined([(*item[:3], AS_RECEIVED + item[3]) if item[0] == "record" and item[2] in records else item
                            for item in prepared.parse(text)])


# ---- the replies

def whole(reply):
    """A reply with each half character of its text replaced: the store keeps a refused one as it came."""
    return dataclasses.replace(reply, text=bilingual.whole(reply.text)) if isinstance(reply, models.Reply) else reply


def entry(text, stop, given, checking):
    made = bilingual.entry(bilingual.read(text, stop), given)
    return made, faults_of(made, given, checking)


def faults_of(made, given, checking):
    """`bilingual.code_faults`, and what only the Incident's own text and its stored Summary (`checks.Asked`) tell."""
    return bilingual.code_faults(made, given) + stray_faults(made, given, checking) + lost_fault(made, checking)


def sources(given, checking):
    """The input as it came and as it was sent: a run of another script in either is the sources' own."""
    return f"{checking.text}\n{given.text}"


def stray_faults(made, given, checking):
    """A fault for each of the reply's fields with a run of another script that no source writes, of those that would be
    published (`checks.script_runs`: never a condition's quote, which is not)."""
    known = f"{checking.own}\n{sources(given, checking)}"
    runs = [run for run in dict.fromkeys(checks.script_runs(made)) if run not in known]
    if not runs:
        return []
    fields = [(key, text) for key, text in made["raw"].items() if isinstance(text, str)] + [
        (f"{key}[{n}]{'.ko' if name == 'ko' else ''}", text) for key in ("conditions", "updates", "steps")
        for n, one in enumerate(made["raw"][key]) for name, text in one.items() if name != "quote" and isinstance(text, str)]
    return [{"code": "stray_script", "field": at, "language": "ko" if re.search(r"[._]ko$", at) else "en",
             "draft_words": text, "message": f"{', '.join(found)} is in another script, and no source writes it so",
             "correction": "Write it in the language of this field.", "of": ", ".join(found)}
            for at, text in fields if (found := [run for run in runs if run in text])]


def lost_fault(made, checking):
    """On a re-summary, one fault for the stored Summary's fixed versions that "meta" has no more (`checks.lost_fixes`:
    one the records call affected, or a higher one of its line stands for, is no loss)."""
    lost = checks.lost_fixes(checking.stored, list(checking.bounds), made["en"], checking.text, every=True)
    return [{"code": "lost_fix", "field": "meta.fixed", "language": "both", "draft_words": made["raw"]["meta"]["fixed"],
             "message": f"the stored Summary gives {', '.join(lost)} as a fixed version, and meta (fixed, fixes) has it no more",
             "correction": "Put it back, in meta and in the update it belongs to, only if the sources still give it as a fix; "
                           "if they do not, or say it was withdrawn or does not fix the flaw, leave it out.",
             "of": ", ".join(lost)}] if lost else []


def draft_landed(summarizer, address, written, reply, line, flight):
    """The Summary of a draft (`checks.Checked`), or None: it had faults and is on its way back. `checks.Refused` for one
    that is no entry."""
    line |= category(reply)
    made, faults = entry(reply.text, reply.stop, written.given, flight[2])
    if not bilingual.to_mend(faults):
        return summary(summarizer, written, made, faults, line, flight)
    summarizer.trail.write(line | {"faults": named(faults), "outcome": "to mend"})
    summarizer.tables.keep_draft(address, {"of": asked_with(written.request), "reply": reply.text})
    held = {key: value for key, value in line.items() if key not in TOKENS}  # its tokens are said once
    written = dataclasses.replace(written, made=made, faults=faults, line=held)
    if summarizer.tables.probe_at() is None:
        mend(summarizer, address, written, flight)
    else:
        summarizer.waiting[address] = flight, dataclasses.replace(written, why="the budget is out")
    return None


def mend(summarizer, address, written, flight):
    """Sends a draft back to its writer with the faults code found: the same request, two turns more."""
    settings, now = summarizer.settings, summarizer.clock()
    request = dataclasses.replace(
        written.request, kind="mend", effort=settings.effort_v3_mend, max_tokens=settings.number("max_tokens_v3_mend"),
        mend=models.Mend(bilingual.draft_text(written.made), bilingual.REVISE, bilingual.fault_list(written.faults)))
    summarizer.model.start(request)  # first: an error of it must leave nothing in flight that never lands
    summarizer.flying[address] = flight
    summarizer.bilingual[address] = dataclasses.replace(written, started=now, first=written.first or now)


def resume(summarizer, now):
    """After a start or a budget pause: the kept drafts' mends are asked before anything else, so that none waits long."""
    for address in summarizer.tables.unsummarized():
        if (summarizer.tables.kept_draft(address) and address not in summarizer.flying and summarizer.may_ask()
                and len(summarizer.flying) < summarizer.settings.number("summaries_at_once")):
            summarizer.start(now, address)


def ask_waiting(summarizer):
    """The drafts whose mend the platform failed (`Summarizer.waiting`), at every step: each mend is asked again once an
    error's wait is over (`may_ask`), before any other request and with no try counted, but no more after
    `error_alert_after` errors of its own or once `request_timeout_seconds_v3` have passed since it was first asked. Then
    the draft is stored unmended, or is a refused try when it is not to be published. While the budget is out nothing is
    asked, for as long as that lasts: a draft to be published is stored at once. Another waits in the store alone, so
    that its Incident is looked at and served as any other meanwhile, and `resume` goes on with it: its mend, or a new
    draft when its facts changed."""
    settings, tables = summarizer.settings, summarizer.tables
    for address, (flight, written) in list(summarizer.waiting.items()):
        now, held = summarizer.clock(), tables.asked_now(address)  # held: not dropped, put into another or started again
        if tables.probe_at() is not None:
            if not publishable(summarizer, address, written, flight):
                del summarizer.waiting[address]
                summarizer.resumed = False
                continue
        elif held and written.failed < settings.number("error_alert_after") and (
                not written.first or now - written.first < settings.number("request_timeout_seconds_v3")):
            if summarizer.may_ask() and len(summarizer.flying) < settings.number("summaries_at_once"):
                del summarizer.waiting[address]
                mend(summarizer, address, written, flight)
            continue
        del summarizer.waiting[address]
        land(summarizer, address, flight, written, bilingual.Mend(written.made, written.faults, written.why), None)


def publishable(summarizer, address, written, flight):
    try:
        return bool(summary(summarizer, written, written.made, written.faults, {}, flight))
    except (sqlite3.Error, OSError):
        raise
    except Exception:
        return False


def mend_landed(summarizer, request, reply):
    """What came of a mend: its entry stored, or the draft's when it is refused (`bilingual.mended`). One the platform
    failed waits to be asked again (`ask_waiting`)."""
    address = request.incident
    flight, written, reply = summarizer.flying.pop(address), summarizer.bilingual.pop(address), whole(reply)
    now = summarizer.clock()
    paid = {"at": stamp(now), "request": request.kind, "incident": address, "model": request.model,
            "seconds": round(now - written.started, 3)}
    if isinstance(reply, models.Failed):
        why = f"the mend failed: {reply}"
        if not reply.too_long:
            summarizer.waiting[address] = flight, dataclasses.replace(written, failed=written.failed + (not reply.budget), why=why)
            return summarizer.failed(request, reply, written.started)
        result = bilingual.Mend(written.made, written.faults, why)  # no error to wait out
        summarizer.trail.write(paid | {"outcome": "too long", "reason": summarizer.cut(reply)})
    else:
        summarizer.answered()
        try:
            result = bilingual.mended(written.made, written.faults, reply.text, reply.stop, written.given,
                                      lambda made, given: faults_of(made, given, flight[2]))
        except Exception as error:  # one the code did not foresee: the paid draft is kept
            result = bilingual.Mend(written.made, written.faults, checks.unforeseen(error))
        summarizer.trail.write(paid | usage(reply) | category(reply) | (
            {"outcome": "refused", "reason": summarizer.cut(result.refused)} if result.refused else {"outcome": "mended"})
            | ({"new_faults": named(result.new)} if result.new else {}))
    return land(summarizer, address, flight, written, result, reply)


def land(summarizer, address, flight, written, result, reply):
    """A draft's Summary after its mend (`bilingual.Mend`): stored, or a refused try when it is not to be published."""
    now = summarizer.clock()
    line = written.line | {"at": stamp(now)}
    if not summarizer.tables.asked_now(address):  # dropped, put into another or started again meanwhile
        summarizer.trail.write(line | {"outcome": "dropped"})
        return True
    if result.refused:
        line["unmended"] = summarizer.cut(result.refused)
    try:
        checked = summary(summarizer, written, result.entry, result.faults, line, flight)
    except (sqlite3.Error, OSError):
        raise
    except Exception as error:
        error = error if isinstance(error, checks.Refused) else checks.Refused(checks.unforeseen(error))
        return summarizer.refused(address, error, reply, line, flight, now)
    return summarizer.keep(address, checked, flight[2], flight[1], line, now)


def summary(summarizer, written, made, faults, line, flight):
    """An entry as `Summarizer.keep` takes it, its faults and the labels not taken on the log line."""
    _, candidates, checking, _ = flight
    stored = bilingual_document.stored(made, faults, written.given, checking.stored, written.facts, summarizer.vendors,
                                       candidates, summarizer.settings.numbers)
    repairs.stated_severity(stored.summary, checking)
    if faults:
        line["faults"] = named(faults)
    if conflict := checks.fixed_conflict(list(checking.bounds), stored.summary):
        line["fixed_conflict"] = summarizer.cut(conflict)
    if stored.dropped:
        line["labels_dropped"] = [summarizer.cut(": ".join(filter(None, (one["label"], one["why"], one.get("value")))))
                                  for one in stored.dropped]
    if stray := checks.stray_script(checking.own, stored.summary, sources(written.given, checking)):
        raise checks.Refused(stray, conflict=True)
    # The input's own runs, as today's check keeps them: `checks.sound` reads the stored Summary with them.
    words = sorted({run for run in checks.script_runs(stored.summary) if run not in checking.own})
    # Logged with this conflict, it is no reason for a Summary again while the records' bounds stay (`due.again`).
    basis = conflict and summarizer.tables.asked_basis(written.request.incident) | {"fixed_conflict": conflict}
    return checks.Checked(stored.summary, [], words, basis or None)


def named(faults):
    return [" ".join(filter(None, (one["code"], one["field"], one.get("of")))) for one in faults]


def category(reply):
    return {"category": reply.category} if reply.category else {}
