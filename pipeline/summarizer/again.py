"""Puts named Incidents back on the line, run with the deploy of an improvement or by hand:

    python -m pipeline.summarizer.again settings.toml <address>...

Each named Incident's failure (its tries, its give-up) is cleared in the store, one with a stored Summary is due again
(it stays shown until the new one is stored), and the running Summarizer asks for it again as for any due one. Before
any is marked, the command says how many Incidents that puts back and how many requests they cost. A command and not
code that revives at start: such code left in place gave every later failure a second round."""

import sys
import time

from pipeline.settings import Settings
from pipeline.store import Store, stamp
from pipeline.summarizer.runner import SUMMARIZER
from pipeline.summarizer.tables import Tables
from pipeline.trail import Trail


def run(settings_path, addresses, clock, say=lambda text: None):
    """{an address: whether it was put back on the line}; each one put back is a line of the Summarizer's log. `say`
    is given, before any is marked, how many Incidents that puts back and the requests they cost."""
    settings = Settings(settings_path)
    store = Store(settings.store, settings.number("store_wait_seconds"))
    try:
        tables, trail = Tables(store), Trail(settings.log_dir / SUMMARIZER, settings.number("log_days"))
        addresses = list(dict.fromkeys(addresses))
        # Those `Tables.again` puts back: a failure kept, or a stored Summary.
        count = sum(1 for address in addresses if tables.failure(address) or tables.stored(address)[0] is not None)
        v3 = settings.summary_writer == "v3"  # it asks no review
        review = settings.review and not v3
        per = 1 + bool(review)  # the Summary's request, and its review's when `review` is on
        say(f"{count} Incident{'' if count == 1 else 's'} to be summarized: {count * per} request"
            f"{'' if count * per == 1 else 's'}, {per} each (the Summary{', its review' if review else ''});"
            f" more for {'its one mend when code finds faults, for ' if v3 else ''}each refused reply"
            f" (up to {settings.number('max_tries')} tries) and for a group's per-CVE lines")
        done = {address: tables.again(address) for address in addresses}
        for address in (address for address, cleared in done.items() if cleared):
            trail.write({"at": stamp(clock()), "again": address})
        return done
    finally:
        store.close()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    for address, cleared in run(sys.argv[1], sys.argv[2:], time.time, print).items():
        print(f"{address}: {'back on the line' if cleared else 'no failure or Summary kept: nothing done'}")
