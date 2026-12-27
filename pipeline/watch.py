"""Every part watches the other three: while one part lives, a part that falls silent is told.

A part calls `others` where it says it is alive. One silence is told once however many parts see it, and its end
once: the telling is taken in the store (`Store.silent`, `Store.back`), so a part that starts again tells nothing
a second time."""

from pipeline.store import FETCHER, PROCESSOR, PUBLISHER, SUMMARIZER

PARTS = (FETCHER, PROCESSOR, SUMMARIZER, PUBLISHER)


def others(me, store, settings, trail, now, began):
    """Looks at the three other parts' signs of life. A silence is counted from the later of the part's last sign
    and `began`, this part's own start: a part that never spoke is told too, and parts started together after a
    long stop are not told at the start. Gives when the next silence would begin (None: none would)."""
    soonest = None
    for part in PARTS:
        if part == me:
            continue
        # The Processor's is the time after which the Fetcher slows: one meaning of "the Processor is silent".
        most = settings.number("dead_after_seconds" if part == PROCESSOR else f"{part}_silent_seconds")
        sign = store.last_alive(part)
        since = began if sign is None else max(sign, began)
        if now - since >= most:
            if store.silent(part, now):
                trail.alert(now, f"silent: no sign of life from the {part.capitalize()} for {most} s")
            continue
        soonest = since + most if soonest is None else min(soonest, since + most)
        if sign is not None and now - sign < most and store.back(part):  # its own sign is new, not only our start
            trail.alert(now, f"back: the {part.capitalize()} says it is alive again")
    return soonest
