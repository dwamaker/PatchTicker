"""Run by hand after the delete guard held the Publisher:

    python -m pipeline.publisher.accept clock settings.toml
    python -m pipeline.publisher.accept deletes settings.toml

`clock` keeps the time now as the last whole pass's and ends a jump, so the next pass measures from it and is whole. A
command and not a rule that ends the hold by itself: the only clocks the store holds are this machine's, so new data
cannot tell a wrong clock from a right one. `deletes` lets the next whole pass's deletes through, once, whatever share
of a kind they are; with the seed, also the files the hold counted that the seed's Incidents still feed, kept as last
written: written again with the seed's entries alone. A file the record holds as the seed's is not held: written in
the held pass with the seed's entries alone."""

import sys
import time

from pipeline.publisher.runner import PUBLISHER
from pipeline.publisher.tables import Tables
from pipeline.settings import Settings
from pipeline.store import Store, stamp
from pipeline.trail import Trail


def run(settings_path, clock, what="clock"):
    settings = Settings(settings_path)
    store = Store(settings.store, settings.number("store_wait_seconds"))
    try:
        now = clock()
        tables = Tables(store)
        tables.accept_clock(now) if what == "clock" else tables.keep_leave(now)
        Trail(settings.log_dir / PUBLISHER, settings.number("log_days")).write({"at": stamp(now), what: "accepted"})
        return now
    finally:
        store.close()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("clock", "deletes"):
        sys.exit(__doc__)
    print(f"the {sys.argv[1]} accepted: {stamp(run(sys.argv[2], time.time, sys.argv[1]))}")
