"""Picking: an Incident's facts in, the pages a Summary of it reads out, in order. Pure.

The lead Mention's page; vendors' notices and national notices; write-ups that are not news (news: `Mention.news`);
news; round-ups; discussions. One page per host before a second from the same host. Never Hacker News, a repository or
cve.org's record page (the record itself is read whole). The Summarizer names the first `pages_per_summary` of them
for the Processor to ask, less the hosts never asked (the runner). The Summary's input, which the Publisher's reading
of an Incident makes too, reads it."""

from pipeline.mentions import host, on  # moved with the Mentions, which the Processor makes

KINDS = ("advisory", "writeup", "discussion", "notice", "curator")  # the kinds whose pages are read


def pages(facts):
    """Every address of the Incident's Mentions whose page a Summary would read, best first; a Summary reads the first
    `pages_per_summary` of them."""
    def rank(m):
        if m.url == facts.lead:
            return 0
        if m.kind in ("advisory", "notice"):
            return 1
        if m.kind == "writeup":
            return 3 if m.news else 2
        return 4 if m.kind == "curator" else 5

    # A Mention judged in passing for the Incident is never read for it.
    candidates = sorted((m for m in facts.mentions if m.kind in KINDS and m.url not in facts.passing
                         and host(m.url) not in ("news.ycombinator.com", "cve.org")), key=rank)
    seen, first, later = set(), [], []
    for m in candidates:
        (later if host(m.url) in seen else first).append(m.url)
        seen.add(host(m.url))
    return first + later
