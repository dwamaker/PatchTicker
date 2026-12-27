"""What is kept of a Source's received answers: the latest state of every entry seen within keep_days, as a whole list's
newest answer holds the latest state of its rows.

Kept so are only the forms whose entries can slide out of the newest answer (`SLIDING`); a Source's whole state
keeps its newest answer only (`Tables.keep_latest`). An entry is told apart by its id and what it says, as the
Processor tells a feed's entries apart (`linking.digest` of what the reader gives for it): a feed's extract, the
delta's line, the log's notice, a story's points, an advisory. The newest answer stays; an older one goes when, for
every entry it holds, a later kept answer holds that id (it is superseded), or the most recent earlier kept answer
that holds that id holds it saying the same. So the answers that hold the last state of an entry no later answer
holds are kept. Machine work and nothing else: no entry is judged."""

import json
import zlib
from collections import Counter

from pipeline.processor import readers
from pipeline.processor.linking import digest
from pipeline.settings import FEED_KINDS


# The one place that says which answers are kept by what they hold: the forms whose entries can slide out of the
# newest answer while the Source still holds them (a feed's, the CVE list's delta, a notice log, HN's stories by their
# points, a window of GitHub's advisories). A form is a Source's kind, but a facts Source's is the form its reader
# gives.
SLIDING = frozenset(FEED_KINDS) | {"cve-list", "notice-log", "points", "advisories"}


def slides(kind, form=None):
    """Whether a Source's answers of this kind (and, for facts, of this form) are kept by what they hold."""
    return (form if kind == "facts" else kind) in SLIDING


def entries(kind, own, body, text=None):
    """{an entry's id: what it says, as a short digest} of one answer of a form that slides (`SLIDING`), by the
    reader the Processor reads its Source with, every entry of it. `text`: the Markdown copy, which a list page's
    reader reads. Raises what the reader raises on a body it cannot read, and `readers.Unreadable` for a form that
    does not slide."""
    if kind in FEED_KINDS:
        if own.get("reader") in readers.COPIED:
            got = readers.COPIED[own["reader"]](text or "", own, body)
        else:
            got = (readers.NAMED[own["reader"]] if own.get("reader") else readers.feed)(body)
        pairs = [(one.id, one) for one in got]
    elif kind == "cve-list":
        pairs = [(line[0], line) for line in readers.delta(body)]
    elif kind == "facts":
        form, got = readers.FACTS.get(own.get("reader"), readers.facts)(body)
        if form == "points":
            pairs = list(got)
        elif form == "advisories":  # an advisory by its GHSA id
            pairs = [(one["ghsa_id"], one) for one in got]
        else:
            raise readers.Unreadable(f"no entries are read of facts of form {form}")
    elif kind == "notice-log":
        pairs = [(one["id"], one) for one in readers.notices(body)]
    else:
        raise readers.Unreadable(f"no entries are read of a Source of kind {kind}")
    # 16 bytes of the digest: two contents of one id that differ are told apart all the same, at half the size.
    return {id: digest(said)[:16].hex() for id, said in pairs}


def packed(held):
    return zlib.compress(json.dumps(held, sort_keys=True).encode("utf-8"))


def unpacked(blob):
    return json.loads(zlib.decompress(blob))


def going(kept, stays=(), when=None):
    """Of a Source's kept answers, [(an answer, its entries)] oldest first, the answers that go. Looked at oldest
    first, each against what is kept at that moment: an earlier one that went is no longer kept, every later one is.
    The newest, and the answers in `stays`, stay.

    `when`: {an answer: the time it is aged by}, moved here. An answer that goes for an earlier one (an entry no later
    kept answer holds, said the same by the earlier one) passes its time on to it: the earlier one now stands for that
    entry as last seen, and is aged keep_days after it, not after its own time. So an answer may stay longer than its
    oldest entry needs, for another it stands for: more is kept, never less. One that goes for a later answer passes
    nothing on: the later one's own time is the entry's last sight."""
    later = Counter(id for _, held in kept for id in held)  # of each id, how many kept answers after this one hold it
    last, holder, gone = {}, {}, []  # of each id, what the most recent earlier kept answer that holds it says; which
    for n, (answer, held) in enumerate(kept):
        later.subtract(held.keys())
        if n < len(kept) - 1 and answer not in stays and all(later[id] > 0 or last.get(id) == said
                                                             for id, said in held.items()):
            gone.append(answer)
            for id in held if when is not None else ():
                if later[id] <= 0:  # it went for the earlier one
                    when[holder[id]] = max(when[holder[id]], when[answer])
            continue
        last.update(held)
        holder.update(dict.fromkeys(held, answer))
    return gone
