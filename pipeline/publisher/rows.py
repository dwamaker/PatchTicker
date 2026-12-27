"""`board/rows.json`: the week the Board draws first, before the whole week (`web/app.mjs` `main`, `checkForNew`). Each
Incident whole, as in `board/recent.json`, or as its light view (`rows: true`), which carries what a row draws; the
opened panel and a search fetch the whole week first (`web/app.mjs`). Both rules are the live file's, checked against
`recent.json` of the same moment."""

from pipeline import document
from pipeline.publisher import highlights

# What only the opened panel reads.
DROPPED = ("cve_links", "cve_scores", "cve_texts", "public_date", "distro_rows", "distro_credits", "score_by")
DROPPED += (document.RECORD_FACTS,)  # each CVE's record facts: the opened panel's and the page's, no row's
DROPPED += (document.TEMPLATES,)  # each CVE's Nuclei templates' pages: the opened panel's and the page's
DROPPED += (document.TIMELINE,)  # the Incident's timeline: the page's and the opened panel's, no row's
DROPPED += (document.LINES_PENDING,)  # that a CVE's own line is still to come: beside its line, in the panel and the page
DROPPED += (document.LISTING,)
SUMMARY_DROPPED = ("lead", "fixed", "command", "stopgap", "fixes", "stopgap_file", "titles_ko", "widely_used",
                   "exploited_review", "exploited_input",
                   "poc_public", "library", "partly_fixed")  # read by the panel only (`web/app.mjs` `details`,
                                                             # `easyPanel`)
# These lists name the fields the site's rows do not read (`web/app.mjs`): another list would drop what a row shows or
# carry what none reads; not settings.
LANGUAGE_DROPPED = ("easy_conditions", "easy_action", "command_for", "stopgap_then", "cve_lines")
LANGUAGE_EMPTIED = {"mitigation": "", "conditions": []}


def light(made):
    """The row view of a document: the panel's text left out, what the row draws kept: its title falls back from the
    Summary's to `quick_title`'s to the Brief's, so the Brief's text stays while the Summary gives no title; the Easy
    line falls back from `easy` to the Summary's text, so that stays while `easy` is empty. `rowShows` compares
    `quick_title`'s titles with the whole row's, so they stay; the rest of it only while it is the row's title, the
    Summary giving none."""
    view = {key: value for key, value in made.items() if key not in DROPPED} | {"rows": True}
    summary = made.get("summary")
    titled = bool(summary and (summary.get("ko") or {}).get("title"))
    view["brief"] = {"text": "" if titled else made["brief"]["text"]}
    if titled and isinstance(made.get("quick_title"), dict):
        view["quick_title"] = {language: {"title": made["quick_title"][language]["title"]}
                               for language in ("ko", "en") if "title" in (made["quick_title"].get(language) or {})}
    view["mentions"] = [{"kind": m["kind"]} | ({"points": m["points"]} if "points" in m else {})
                        for m in made["mentions"]]
    if summary:
        view["summary"] = {key: value for key, value in summary.items() if key not in SUMMARY_DROPPED}
        for language in ("ko", "en"):
            if isinstance(summary.get(language), dict):
                view["summary"][language] = {key: value for key, value in summary[language].items()
                                             if key not in LANGUAGE_DROPPED} | {
                    key: empty for key, empty in LANGUAGE_EMPTIED.items() if key in summary[language]}
                if summary[language].get("easy") and "summary" in summary[language]:
                    view["summary"][language]["summary"] = ""
    return view


# What the site's search reads of an Incident (`web/board.mjs` `searchText` and its `summaryText`), in its order, for
# `board/days/<day>.search.json`: the Brief's text; of the Summary in each language these texts (`conditions` a list);
# then the Summary's own; then the CVE ids and the titles of the Mentions but the curator's. The Product names and ids
# the site adds it works out itself from the row: not here. Another list would find what the site does not, or miss
# what it finds; not settings.
SEARCH_LANGUAGES = ("ko", "en")
SEARCH_LANGUAGE_TEXTS = ("title", "summary", "conditions", "mitigation", "easy")
SEARCH_SUMMARY_TEXTS = ("products", "command", "stopgap", "devices")
SEARCH_UNTITLED = "curator"  # a newsletter's title names its lead story only


def search_text(made):
    """The text the site's search reads of a document, joined with "\\n" as `searchText` joins it (a missing text as
    "", as JavaScript's `join` gives an absent one)."""
    texts = [made["brief"]["text"]]
    summary = made.get("summary")
    if summary:
        for language in SEARCH_LANGUAGES:
            own = summary.get(language) or {}
            for key in SEARCH_LANGUAGE_TEXTS:
                texts += own.get(key) or [] if key == "conditions" else [own.get(key) or ""]
        for key in SEARCH_SUMMARY_TEXTS:
            texts += summary.get(key) or [] if key in ("products", "devices") else [summary.get(key) or ""]
    texts += made["cves"]
    texts += [m.get("title") or "" for m in made["mentions"] if m["kind"] != SEARCH_UNTITLED]
    return "\n".join("" if text is None else str(text) for text in texts)


def whole(week, now, newest, count, days, numbers=document.DEFAULTS):
    """The ids whole in the rows: the `newest` on the Board by published (else first seen), then the id, and the
    week's Highlights by the settings' `numbers`. `now`: seconds."""
    shown = sorted((made for made in week if highlights.on_board(made)),
                   key=lambda made: (highlights.published_at(made), made["id"]))
    return {made["id"] for made in shown[max(0, len(shown) - newest):]} | {
        made["id"] for made in highlights.pick(week, round(now * 1000), count, days, numbers)}
