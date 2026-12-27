"""The CVSS scores of an Incident's CVEs, picked by machine from what Sources gave: one rule, written by the Processor
and read by the Summarizer, which only raises a score on top of it (a page's own score) or puts a CVE its Summary
calls attacked first. How an Incident ranks is not here."""

# On equal scores the first by this order of versions, then the first given (the record's CNA before its ADPs).
TIES = ("3.1", "3.0", "4.0")


def best(given, versions="34"):
    """(score, vector) of the highest of the scores kept (`{version, score, vector}` each) whose CVSS version starts
    with one of `versions`; (None, "") when there is none."""
    found = [(n, one) for n, one in enumerate(given) if str(one.get("version") or "?")[:1] in versions]
    if not found:
        return None, ""
    tie = lambda one: TIES.index(one["version"]) if one.get("version") in TIES else len(TIES)
    _, top = min(found, key=lambda f: (-f[1]["score"], tie(f[1]), f[0]))
    return top["score"], top.get("vector") or ""


def per_cve(cves, recorded, nvd):
    """{a CVE: {cvss, vector}} for each CVE given a score: its record's highest CVSS 3.x or 4.0 (`recorded`: {a CVE:
    the scores its record gives}), NVD's when higher (`nvd`: {a CVE: the scores NVD gives}); NVD's CVSS 2 only for a
    CVE nobody gives a 3.x or 4.0 score (a record's own CVSS 2 never counts)."""
    found = {}
    for cve in cves:
        score, vector = best(recorded.get(cve) or [])
        higher, its = best(nvd.get(cve) or [])
        if higher is not None and (score is None or higher > score):
            score, vector = higher, its
        if score is None:
            score, vector = best(nvd.get(cve) or [], "2")
        if score is not None:
            found[cve] = {"cvss": score, "vector": vector}
    return found


def ranked(cves, scored, first=()):
    """The CVEs' order (those in `first` first, then those with a score, by score), the highest score and the first CVE
    in the order holding it."""
    order = sorted(cves, key=lambda c: (c not in first, c not in scored, -scored[c]["cvss"] if c in scored else 0))
    score = max((s["cvss"] for s in scored.values()), default=None)
    return order, score, next((c for c in order if c in scored and scored[c]["cvss"] == score), None)


def shape(order, score, top, scored):
    """The values in the site's shape: the order and the score; the CVE it belongs to and each CVE's score only for
    more than one CVE (`board.mjs` `scoreCve`, `cveScore`)."""
    found = {"cves": list(order)} | ({"cvss": score} if score is not None else {})
    if len(order) > 1:
        found |= ({"top_cve": top} if top else {}) | ({"cve_scores": scored} if scored else {})
    return found
