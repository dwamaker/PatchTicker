"""Due: an Incident's facts in; whether it is a candidate, and its priority among the candidates, out. Pure.

A round-up's, a news Source's and the mailing list's Mentions are told by their Source's kind. A candidate is
summarized at once; the rest wait behind every candidate."""

import re
from datetime import datetime, timezone

from pipeline import document, inputs, records
from pipeline.settings import DAY
from pipeline.summarizer import checks

# The severity word an official notice page states under its own label: only the word right after the label, so "a
# critical component" never counts.
SEVERITY = re.compile(r"\b(?:severity|security risk)\s*:?\s*(highly critical|moderately critical|less critical"
                      r"|not critical|critical|high|important|moderate|medium|low)\b", re.I)
SEVERITY_WORDS = {"highly critical": "critical", "important": "high", "moderate": "medium",
                  "moderately critical": "medium", "less critical": "low", "not critical": "low"}
PROVISIONAL = {"critical": "highest", "high": "high"}  # medium and low change nothing


def severity_word(text):
    """The severity word one official notice page's text states, as critical|high|medium|low, or None."""
    found = SEVERITY.search(inputs.plain(text))
    if found:
        word = " ".join(found[1].lower().split())
        return SEVERITY_WORDS.get(word, word)
    return None


def stated_level(facts):
    """"highest" or "high" while the Incident has no score and a vendor's notice among its Mentions states Critical or
    High on its kept page; else None. A score always wins: a record's, NVD's or a sheet's, never an advisory page's
    raise alone."""
    if own_score(facts) is not None:
        return None
    return next((PROVISIONAL[word] for m in facts.mentions if m.kind == "advisory"
                 if (word := severity_word(facts.pages.get(m.url))) in PROVISIONAL), None)


def own_score(facts):
    """The Incident's score but for what an advisory page's raise alone gives (`facts.raised`)."""
    if not facts.raised:
        return facts.score
    return max((before for c, s in facts.scores.items() if (before := facts.raised.get(c, s["cvss"])) is not None),
               default=None)


def heard(facts):
    """Its Mentions but those judged in passing for it: those make it no candidate and rank it no higher."""
    return [m for m in facts.mentions if m.url not in facts.passing]


def of_kind(facts, kinds, kind):
    return [m for m in heard(facts) if m.source is not None and kinds.get(m.source) == kind]


def candidate(facts, kinds, now, numbers, covered=False):
    """Summarized at once, never left for the rest: attacked and no Summary has covered that yet (`covered`), at any
    age; or published (else first seen) within `candidate_days` and any of: attacked, a score of `candidate_score` or
    more, a story with `buzz_points` or more, a round-up's Mention, a Mention that is news, no CVE and a Mention of
    the mailing list, a vendor's notice stating Critical or High while no score exists. `kinds`: {a Source's name:
    its kind}."""
    if facts.attacked and not covered:
        return True
    if (facts.published or facts.first_seen) < now - numbers["candidate_days"] * DAY:
        return False
    buzz = max((m.points or 0 for m in of_kind(facts, kinds, "stories")), default=0) >= numbers["buzz_points"]
    return bool(facts.attacked or (facts.score or 0) >= numbers["candidate_score"] or buzz
                or of_kind(facts, kinds, "round-up") or any(m.news for m in heard(facts))
                or (not facts.cves and of_kind(facts, kinds, "mailing-list")) or stated_level(facts))


def exploited(facts, summary):
    """Attacked: the Processor's listing, or a stored Summary that reports attacks with the source that reports
    them."""
    return bool(facts.attacked or (summary.get("exploited") is True and isinstance(summary.get("exploited_source"), str)
                                   and summary["exploited_source"]))


def level(facts, numbers, summary):
    """The Board's level ("highest", "high", "notice"): attacked, a score of `urgent_score` or more, or while no
    score exists a stored Summary's severity read from an official notice; then `candidate_score`."""
    score = facts.score
    source = summary.get("severity_source")
    provisional = PROVISIONAL.get(summary.get("severity")) if score is None and isinstance(source, str) and source else None
    if exploited(facts, summary) or (score is not None and score >= numbers["urgent_score"]) or provisional == "highest":
        return "highest"
    return "high" if (score is not None and score >= numbers["candidate_score"]) or provisional == "high" else "notice"


def known(facts, known_list, summary):
    """A well-known product: one its records name, or one a stored Summary names (its platforms never count); on no
    list, a Summary that calls the product widely used. One rule with the label the site reads (`Known.field`)."""
    return bool(known_list.field(facts, summary))


def priority(facts, kinds, numbers, known_list, summary=None):
    """The sort key among candidates, lowest first: the highest level (attacked, a score of `urgent_score` or more,
    or a stated Critical); attacked; a score of `urgent_score` or more; a well-known product; a round-up's pick; a
    score of `candidate_score` or more or a stated level; the rest. `summary`: the stored Summary, or None."""
    summary = summary or {}
    score, stated = facts.score or 0, stated_level(facts)
    return ("highest" not in (level(facts, numbers, summary), stated), not facts.attacked,
            score < numbers["urgent_score"], not known(facts, known_list, summary),
            not of_kind(facts, kinds, "round-up"), score < numbers["candidate_score"] and not stated)


def recent(facts, now, numbers):
    """The later of its published time (else first seen) and the last day one of its CVEs was listed as attacked is
    within `candidate_days`, the last day still in (as `candidate`). The listed day back to seconds is midnight UTC,
    the `added` the store holds. Every attacked Incident has a listed day: `Facts.attacked` is filled only from the
    catalog's rows, and a row with no day is refused (`readers.kev_row`)."""
    listed = max(facts.attacked.values(), default=None)
    listed = datetime.fromisoformat(listed).replace(tzinfo=timezone.utc).timestamp() if listed else 0
    return max(facts.published or facts.first_seen or 0, listed) >= now - numbers["candidate_days"] * DAY


def order(due, kinds, now, numbers, known_list, summaries=None, covered=()):
    """The due Incidents' facts, given in the order of arrival, in the order they are asked: the recent candidates
    (`recent`) by priority, then the candidates that are not recent (attacked long ago, published long ago: the past
    program's) by priority, then the rest; inside one step the newest published (else first seen) first, then the
    order of arrival, so that nothing published or listed as attacked today waits behind the past program's older
    ones. `summaries`: {an address: its stored Summary}; `covered`: the addresses whose stored Summary has seen them
    attacked."""
    summaries = summaries or {}

    def key(facts):
        newest = -(facts.published or facts.first_seen or 0)
        if candidate(facts, kinds, now, numbers, facts.address in covered):
            return (0, not recent(facts, now, numbers),
                    priority(facts, kinds, numbers, known_list, summaries.get(facts.address)), newest)
        return 1, newest
    return sorted(due, key=key)



def repos(facts):
    return sum(1 for m in facts.mentions if m.kind == "repo")


def new_repos(facts, before, stored):
    """Repositories joined since the stored Summary, which says no PoC is public; asked once (a basis written from it
    holds `poc_asked`). Only with a CVE: a CVE-less story's repository is the story's own project."""
    before = before or {}
    return (bool(facts.cves) and (stored or {}).get("poc_public") is False and not before.get("poc_asked")
            and repos(facts) > before.get("repos", 0))


def solved(facts):
    """The CVEs whose whole record's CNA states a solution: its `solutions` list is not empty (no word is read)."""
    return sorted(cve for cve, record in facts.whole.items()
                  if isinstance(given := records.cna(record).get("solutions"), list) and given)


def new_fixes(facts, before, stored):
    """A fix in its records that the stored Summary's basis did not hold, while that Summary states none
    (`document.fix_stated`: its fix fields, no prose): a fixed version (`facts.fixes`), a first fixed version among
    the bounds ("product<version" of `facts.bounds`; "<=" is the last affected one), or a record that states a
    solution (`solved`). Asked once for all three (a basis written from it holds `fix_asked`). A basis written before
    it held one of them sees none of it arrive. GitHub's reviewed advisories join here once `Facts` holds them. A
    Summary partly fixed (`partly_fixed`) is asked at each such fix, `fix_asked` or not: the rest's fix may be it
    (`max_summaries` bounds it)."""
    before = before or {}
    lacked = lambda now, key: set(now) - set(before.get(key, now))  # noqa: E731
    partly = bool(stored) and stored.get("partly_fixed") is True
    return (bool(stored) and (partly or not document.fix_stated(stored) and not before.get("fix_asked"))
            and bool(lacked(facts.fixes, "fixes") or lacked([b for b in facts.bounds if "<=" not in b], "bounds")
                     or lacked(solved(facts), "solutions")))


def basis(facts, merged, before=None, stored=None):
    """What a Summary is written from, as far as the triggers go: its CVEs, attacked, its vendors' notices, the
    addresses gone into it (`merged`), its repositories, its records' bounds and fixed versions, the CVEs whose record
    states a solution (`solved`), and `poc_asked` once the repositories asked, `fix_asked` once a fix did. `before`:
    the stored Summary's basis; `stored`: the stored Summary."""
    return {"cves": sorted(facts.cves), "attacked": bool(facts.attacked),
            "advisories": sorted({m.url for m in facts.mentions if m.kind == "advisory"}), "merged": sorted(merged),
            "repos": repos(facts), "bounds": list(facts.bounds), "fixes": list(facts.fixes), "solutions": solved(facts),
            **({"poc_asked": True} if (before or {}).get("poc_asked") or new_repos(facts, before, stored) else {}),
            **({"fix_asked": True} if (before or {}).get("fix_asked") or new_fixes(facts, before, stored) else {})}


def again(facts, merged, before, stored, words, max_summaries, unseen=False):
    """Whether a Summary is due: none stored; or, against the stored basis `before`, a CVE it did not see, attacked
    where it was not, a new vendor's notice, an Incident gone into it, a stored Summary no check finds sound (a fixed
    version the records call affected, a word in a stray script, attacks without a source), repositories joined while
    it says no PoC is public (once), a fix in its records while it states none (once, `new_fixes`). A fixed version it
    was stored and logged with as affected (the basis' `fixed_conflict`, v3's) is no reason while the records' bounds
    are the same; it names the first conflict alone, so other bounds may bring another. At
    `max_summaries` only a CVE it did not see. A Summary stored with no basis is never written again. Named to `again`
    by hand (its basis holds `again`): due, whatever the rest says. `words`: those kept with the stored Summary.
    `unseen`: the Incident is off the Board (`incident.shown` 0); a Summary there that says it is none was stored
    unchecked (`checks.summary`), so no check's fault in it makes it due."""
    if stored is None:
        return True
    if before is None:
        return False
    if before.get("again"):
        return True
    now = basis(facts, merged)
    cves = bool(set(now["cves"]) - set(before["cves"]))
    if before["n"] >= max_summaries:
        return cves
    return bool(cves or now["attacked"] > before["attacked"] or set(now["advisories"]) - set(before["advisories"])
                or set(now["merged"]) - set(before["merged"])
                or not (unseen and stored.get("incident") is False
                        or checks.sound(stored, facts.bounds, checks.own_text(facts, words),
                                        before.get("fixed_conflict", "") if now["bounds"] == before.get("bounds") else ""))
                or new_repos(facts, before, stored)
                or new_fixes(facts, before, stored))


def retry(facts, merged, asked, failure, max_tries):
    """Whether a Summary given up (`failure`, its row) is tried once more: given up at `max_tries`, so not yet tried once
    more (that try is one past them), and since the basis its last try was asked on (`asked`), a vendor's notice it
    did not have, or its records' bounds or fixed versions changed. A basis written before it held these has no change
    of them."""
    if not (failure and failure["final"] and failure["tries"] == max_tries and asked):
        return False
    now = basis(facts, merged)
    return bool(set(now["advisories"]) - set(asked["advisories"])
                or now["bounds"] != asked.get("bounds", now["bounds"])
                or now["fixes"] != asked.get("fixes", now["fixes"]))
