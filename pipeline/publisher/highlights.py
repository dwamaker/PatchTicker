"""The week's Highlights, as the site picks them (`web/board.mjs` `filterBoard`, `pickHighlights`, `highlightScore`): a
fixed rule the site runs, ported so `board/rows.json` holds them whole. Times are milliseconds, as the site's."""

import functools
import math
import re
from datetime import datetime, timezone

from pipeline.document import DEFAULTS
from pipeline.publisher.pages import on_board

# What is worked out here, at each write, since it has a clock (it changes with the time of writing though no fact
# changed, so nothing written earlier can hold it): recency (`recency`: the time since published against now), the
# old-event test (`old_event`: the newest CVE's year against this year, the event's day against 14 days before now)
# and the week's pick (`pick`: the days before now, the order by the score at now). The score's other terms are read
# from the one document (`document.STAMPS`, `REST`, `TERMS`); here only their weights, the well-known tier's fallback,
# recency's weight and half-life and the penalty are applied: the settings `highlight_*`, each the site's own number
# by default (`numbers`: the settings' numbers). A day in milliseconds: a unit, not a setting.
DAY_MS = 86400000
HIGHLIGHTS = 20  # the site's HIGHLIGHTS
# The site's own (`web/board.mjs` `oldEvent`; `vendorOf`, an npm scope its vendor), not settings: another would pick
# Highlights the site does not draw as such. So are old_event's two years and 14 days (`oldEvent`).
CVE_YEAR = re.compile(r"^CVE-(\d{4})-", re.IGNORECASE)
SCOPE = re.compile(r"^(@[^/]+)/.*")


def ms(stamp):
    """`Date.parse` of a site time."""
    return round(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() * 1000)


def iso(at):
    """`new Date(at).toISOString()`."""
    at = int(at)
    return datetime.fromtimestamp(at // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{at % 1000:03d}Z"


def published_at(made):
    return made.get("published") or made["first_seen"]


def text(value):
    return isinstance(value, str) and value != ""


def old_event(made, now):
    years = [int(found[1]) for cve in made.get("cves") or [] if (found := CVE_YEAR.match(str(cve)))]
    if years and max(years) <= datetime.fromtimestamp(now // 1000, timezone.utc).year - 2:
        return True
    day = (made.get("summary") or {}).get("event_date")
    return text(day) and day < iso(now - 14 * DAY_MS)[:10]


def tier(made, numbers=DEFAULTS):
    if not made.get("known"):
        return None
    return made.get("known_tier") if made.get("known_tier") in (1, 2, 3) else numbers["highlight_known_tier"]


def recency(made, now, numbers=DEFAULTS):
    value = 1e6 * numbers["highlight_recency"] * 0.5 ** (
        max(0, now - ms(published_at(made))) / (numbers["highlight_half_life_days"] * DAY_MS))
    return math.floor(value + 0.5) / 1e6  # Math.round


def score(made, now, numbers=DEFAULTS):
    """`highlightScore`, of the values the one document carries (attacked, the level, corroborated, the base and
    attention: `document.STAMPS`, `document.REST`, `document.TERMS`), read, never worked out here, and recency at
    `now`, by the settings' `numbers`. The terms in the site's order, so the sum is the same number."""
    exploited = made["attacked"]
    urgency = numbers["highlight_urgent_attacked"] if exploited else (
        numbers["highlight_urgent_highest"] if made["level"] == "highest" else 0)
    known = tier(made, numbers)
    wide = numbers[f"highlight_tier_{known}"] if made["corroborated"] and known else 0
    return (numbers["highlight_base_times"] * made["base"] + wide + urgency + recency(made, now, numbers)
            + made["attention"])


def vendor(made):
    first = (made.get("products") or [{}])[0].get("id") or ""
    return SCOPE.sub(r"\1", first.split(":")[0])


def same_keys(made):
    kind = f"|{made['known_kind']}" if text(made.get("known_kind")) else ""
    name = ((made.get("summary") or {}).get("products") or [None])[0]
    keys = [key for key in (vendor(made) and vendor(made) + kind, text(made.get("known")) and f"known:{made['known']}",
                            isinstance(name, str) and name.strip() and f"name:{name.strip().lower()}") if key]
    return keys or [f"id:{made['id']}"]


def pick(week, now, count=HIGHLIGHTS, days=7, numbers=DEFAULTS):
    """The Highlights of the week's Incidents (`filterBoard` with nothing picked or searched): those on the Board
    published in the `days` before `now` (the site's seven), above the notice level and no old event, in the site's
    show order; then the best each time after the penalty for a row the same as one chosen, `count` at most (the
    site's `HIGHLIGHTS`). The score and the penalty by the settings' `numbers`."""
    since = iso(now - days * DAY_MS)
    scored = {}

    def value(made):
        if made["id"] not in scored:
            scored[made["id"]] = score(made, now, numbers)
        return scored[made["id"]]

    def order(a, b):  # showOrder: the score, the newest, the id
        return (value(b) - value(a)) or (published_at(b) > published_at(a)) - (published_at(b) < published_at(a)) \
            or (a["id"] > b["id"]) - (a["id"] < b["id"])

    rest = sorted((made for made in week if on_board(made) and published_at(made) >= since
                   and made["level"] != "notice" and not old_event(made, now)), key=functools.cmp_to_key(order))
    keys = {made["id"]: same_keys(made) for made in rest}
    chosen = []
    while rest and len(chosen) < count:
        best, top = 0, -math.inf
        for n, made in enumerate(rest):
            here = value(made) - numbers["highlight_penalty"] * sum(any(k in keys[c["id"]] for k in keys[made["id"]])
                                                                    for c in chosen)
            if here > top:
                best, top = n, here
        chosen.append(rest.pop(best))
    return chosen
