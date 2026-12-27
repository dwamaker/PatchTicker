"""The one settings file. Every number has a default and a range; a value outside it stops the start and is named."""

import math
import re
import tomllib
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from pipeline import paging
from pipeline.pacing import host_of

# A day in seconds: a unit, not a setting (the `*_days` settings are read in days).
DAY = 86400
# name: (default, minimum, maximum). The range is what an operator could want, not what the code survives.
NUMBERS = {
    "interval_seconds": (60, 10, 86400),
    "past_interval_seconds": (600, 10, 86400),  # the program for past days: how often it reads a Source
    "past_days_per_day": (1, 0, 90),  # and how many past days a Source may take a day of its running; 0: no limit
    "past_pause_waiting": (200, 0, 10000),  # and it begins no read while this many Incidents wait for a Summary; 0: never
    "deadline_seconds": (120, 5, 600),
    "limit_share": (0.5, 0.05, 0.9),
    "host_gap_seconds": (10, 0.1, 600),
    "first_window_seconds": (86400, 60, 10_368_000),
    "window_overlap_seconds": (120, 0, 86400),
    # A window that holds more than a read may take is halved, never under this: a minute of it is new then.
    "narrowest_window_seconds": (120, 10, 86400),
    "past_narrowest_window_seconds": (60, 10, 86400),  # the same for the program for past days (no overlap there)
    "pages_per_read": (50, 1, 1000),
    "size_cap_bytes": (128 << 20, 1 << 20, 512 << 20),  # of a body as it travels and as it unpacks
    "requests_at_once": (32, 1, 500),
    "retry_after_max_seconds": (3600, 0, 86400),  # 0: a host's Retry-After is not read
    "refused_hold_seconds": (600, 0, 86400),
    "host_requests_at_once": (2, 1, 500),  # no more requests out to one host at once than this
    "asked_at_once": (24, 1, 500),  # no more Asked addresses out at once: the rest of requests_at_once is the Sources'
    "asked_refusals": (10, 1, 1000),  # an Asked address that gave no page this many times in a row rests:
    "asked_rest_seconds": (604800, 3600, 2_592_000),  # this long when the last was a refusal (a 4xx, 429, 503),
    "asked_failing_rest_seconds": (86400, 3600, 2_592_000),  # this long when it was no answer or another 5xx
    "store_wait_seconds": (30, 1, 600),  # how long a write waits for the other program's before it fails
    "body_zlib_level": (6, 1, 9),  # of the zlib a body is kept with in the store (9: smallest, slowest)
    "disk_free_alert_bytes": (1 << 30, 0, 1 << 50),  # less free on the store's disk than this: an alert; 0: none
    "alert_deadline_seconds": (10, 1, 120),
    "status_every_seconds": (600, 10, 86400),
    "dead_after_seconds": (60, 10, 3600),
    "dead_interval_seconds": (600, 60, 86400),
    "dead_turns": (3, 1, 100),
    # The watch on the other parts: no sign of life for this long, one alert, and one more when it is back.
    "fetcher_silent_seconds": (600, 60, 86400),
    "summarizer_silent_seconds": (600, 60, 86400),
    "publisher_silent_seconds": (1800, 60, 86400),  # it says so once a pass, and a pass may be long
    "alert_after_failures": (3, 1, 100),
    "alert_after_refusals": (3, 1, 100),  # a host's refusals in a row (403, 429, 503) before an alert
    "alert_repeat_seconds": (3600, 60, 86400),
    "log_days": (30, 1, 365),
    "markdown_min_characters": (200, 0, 100_000),  # an HTML page whose Markdown is shorter gets none
    "markdown_max_bytes": (5 << 20, 1 << 16, 512 << 20),  # an HTML page larger than this is not converted
    "pdf_max_pages": (50, 1, 5000),  # a PDF of more pages is kept as received, without its text
    "pdf_max_characters": (500_000, 1000, 50_000_000),  # and one whose text is longer
    # The Processor's.
    "keep_days": (90, 1, 3650),  # an item whose own date is further back is dropped
    "alive_every_seconds": (30, 1, 600),
    "idle_seconds": (1, 0.1, 60),  # with nothing to work, how long before it looks again
    "track_interval_seconds": (600, 10, 86400),  # how often an Asked address of an Incident is fetched again
    "track_days": (14, 1, 365),  # for how long, from when the Incident was started
    "track_days_urgent": (30, 1, 365),  # the same, while the Incident is at the urgent level
    "urgent_score": (9.0, 0, 10),  # urgent: attacked, or a score of this or more; a no-score row's base
    "gather_hours": (48, 1, 720),  # the CVEs of one Product published within this of each other are gathered
    "gather_min_cves": (2, 2, 1000),  # once there are this many
    "unreadable_alert_after": (3, 1, 100),  # answers in a row from one Source that cannot be read, before one alert
    # A windowed Source's span that could not be read is asked of the Fetcher again this many times, then one alert.
    "reread_tries": (3, 1, 100),
    # A feed that gave this many entries in one answer and then gives none, this many answers in a row: one alert.
    "emptied_entries": (12, 1, 1000),
    "emptied_alert_after": (3, 1, 100),
    # A CVE's record is asked for when the CVE list names its CVE, not on a timer.
    "record_retry_seconds": (600, 60, 86400),  # how often a record not yet as named is asked again
    "record_tries": (6, 1, 100),  # answers of a missing (404) or unreadable record before its asking ends
    "record_wait_seconds": (604800, 600, 2_592_000),  # a safety net: the latest a record's asking is kept
    "day_utc_offset_hours": (9, -12, 14),  # the clock of "the day it starts": a start takes nothing from before it
    "record_date_slack_seconds": (1, 0, 86400),  # how far a record's own date may lag its naming and still be it
    # A page the Summarizer names is asked for until its first answer.
    "page_retry_seconds": (600, 60, 86400),  # how often it is asked until then
    "page_wait_seconds": (86400, 600, 2_592_000),  # a safety net: the latest it is asked
    # A distribution's per-CVE lookup, asked at its change signal.
    "lookup_days": (7, 1, 90),  # how long a lookup lives from its first ask
    "lookup_more_days": (30, 0, 365),  # and how much longer once it has a line
    "lookup_retry_seconds": (600, 60, 86400),  # how often an ask with no answer yet is sent again
    "lookup_tries": (6, 1, 100),  # unreadable answers of one ask in a row before it ends (the next change asks again)
    "notice_keep_days": (37, 1, 365),  # how long a notice that gives no held CVE a row is kept (a lookup's life)
    # FIRST's EPSS files, a day's compared with the day before's: the files kept, and the highest score a riser must
    # pass is of these; a move up or down of this much makes a mover, and this many movers a day with no rise; a rise
    # of this much over the day before and over that highest score is recorded.
    "epss_history_days": (14, 1, 90),
    "epss_mass_delta": (0.1, 0.01, 1),
    "epss_mass_movers": (100, 1, 1_000_000),
    "epss_record_rise": (0.1, 0.01, 1),
    # An Incident's attention, a term of the Highlights score written beside its list of Mentions: this with a
    # national CERT's notice among them, this with a round-up's, a story's points by the hundred up to this, this with
    # five repositories or more; at most.
    "attention_notice": (3, 0, 100),
    "attention_curator": (2, 0, 100),
    "attention_points": (3, 0, 100),
    "attention_points_per": (100, 1, 100_000),  # a story's points add one for each this many (today: a hundredth)
    "attention_repos": (1, 0, 100),
    "attention_repos_from": (5, 1, 1000),  # from this many repositories on (a whole number)
    "attention_max": (8, 0, 100),
    # The Summarizer's.
    "max_tokens": (8000, 1000, 64000),  # the reply limit of a Summary's request
    "max_tokens_retry": (16000, 1000, 64000),  # the same once a reply of the Incident was cut, or past two pages; not under max_tokens
    "max_tokens_group": (32000, 1000, 64000),  # the same for an Incident of more than one CVE, from its first try; not under max_tokens
    "max_tokens_v3": (64000, 1000, 64000),  # the reply limit of a draft of the writer v3 (`summary_writer`)
    "max_tokens_v3_mend": (16000, 1000, 64000),  # the same for the one request that sends a draft back with its faults
    "max_tries": (3, 1, 10),  # refused replies of one Incident's Summary or quick title before it is given up
    "max_summaries": (3, 1, 20),  # Summaries of one Incident the Summarizer asks by itself (one named to `again` is not counted); past it only CVEs the last did not see ask again
    "request_timeout_seconds": (600, 10, 3600),  # one request to the model, from start to its whole reply
    "request_timeout_seconds_v3": (1500, 10, 3600),  # the same for a request of the writer v3 (`models.Request.timeout`): its drafts reach 58,658 tokens
    "titles_per_request": (10, 1, 50),  # Incidents whose quick titles go in one request
    "max_tokens_titles": (16000, 1000, 64000),  # the reply limit of a quick titles request
    # The order: candidates first, up to summaries_at_once Summaries asked side by side.
    "summaries_at_once": (6, 1, 32),  # Summaries' requests in flight at once
    # A ranking reads every due Incident's facts: while the Processor's marks move, the order is ranked again at most
    # this often; at once when it runs out. 0: at every mark, as before.
    "rank_again_seconds": (300, 0, 3600),
    "candidate_days": (7, 1, 90),  # a candidate is published within this, unless attacked and not yet covered; the
    # candidates published or listed as attacked within this go first
    "candidate_score": (7.0, 0, 10),  # a score of this or more makes a candidate; and a step of the priority
    "buzz_points": (100, 1, 100_000),  # a story with this many points or more makes a candidate
    "probe_seconds": (600, 10, 86400),  # while the budget is out, how often one small request tries it
    "error_wait_seconds": (60, 1, 3600),  # after any other error of the platform, before it is asked again
    "error_alert_after": (3, 1, 100),  # such errors in a row before one alert
    # The input of a Summary.
    "pages_per_summary": (4, 1, 20),  # page texts in a Summary's input, the best picked first
    "page_chars": (8000, 500, 100_000),  # of each page's text; a longer one keeps the sentences about the Incident
    "mentions_listed": (60, 1, 1000),  # Mention lines; the rest are counted by kind
    "cves_in_full": (12, 1, 100),  # CVEs whose whole record is given; the rest get their description only
    "other_cves_chars": (400_000, 1000, 2_000_000),  # the input's length up to which the rest's descriptions are given
    # The page sheets: one request a page of a large Incident, made once and kept, merged into the input.
    "sheet_gate_pages": (4, 1, 50),  # pages to read among the first sheet_pages an Incident needs for sheets
    "sheet_max_cves": (12, 1, 1000),  # an Incident with more CVEs gets none (a vendor's monthly roll-up)
    "sheet_pages": (10, 1, 50),  # the pages a sheet is made of, the best picked first; not under pages_per_summary
    "sheet_page_chars": (30_000, 1000, 500_000),  # of a page's kept text, read by its sheet
    # A group's per-CVE lines past its Summary's own: requests of this many CVEs, at most these rounds per Summary.
    "lines_per_request": (30, 1, 200),
    "lines_rounds": (2, 0, 10),  # 0: none asked
    "lines_days": (30, 1, 365),  # asked only for an Incident first seen within these days
    # The same event: the other CVE-less Incidents a CVE-less Incident's Summary is shown, newest first.
    "same_event_candidates": (20, 0, 200),  # at most this many; 0: none shown
    "same_event_days": (7, 1, 90),  # published within these days
    # And to a CVE-less one, the Incidents with a CVE whose stored product its input names.
    "same_event_cve_candidates": (10, 0, 200),  # at most this many; 0: none shown
    # An entry past this goes without its per-CVE lines, past it again unreviewed.
    "review_max_chars": (60_000, 1000, 1_000_000),
    # A long page's text focused on the Incident: its opening sentences, then the sentences about it with a neighbour
    # each side, unless the sentence is this long or longer (a table row, a list: a block of its own).
    "page_opening_sentences": (4, 1, 50),
    "page_neighbour_chars": (400, 0, 100_000),
    # and past its cut, the Incident's own lines (its CVE ids, its products whole) up to this many more; 0: none
    "page_own_chars": (4000, 0, 100_000),
    "page_section_chars": (3000, 0, 100_000),
    # The same event's list: a candidate whose address is longer is left out; its title and products are cut to these.
    "same_event_address_chars": (200, 10, 2000),
    "same_event_title_chars": (100, 10, 1000),
    "same_event_products_chars": (80, 10, 1000),
    "same_event_affected_chars": (160, 10, 1000),  # and its stored Summary's English conditions
    "sheet_min_chars": (200, 0, 100_000),  # a page with less kept text gets no sheet (a cookie wall, an empty shell)
    # The Message Batch, with `batch` on: the Summaries of the Incidents that are no candidates, at half price. A
    # batch goes when this many wait, or the oldest was first seen this long ago; at most batch_max requests; only
    # Incidents first seen within batch_days. Pending batches are looked at every batch_poll_seconds.
    "batch_min": (100, 1, 10000),
    "batch_wait_hours": (0.5, 0, 24),
    "batch_days": (30, 1, 365),
    "batch_max": (200, 1, 10000),
    "batch_poll_seconds": (600, 10, 86400),
    # A send whose answer never came is looked for among the platform's batches made in its call's window, widened by
    # this each side: how far this host's clock and the platform's may be apart.
    "batch_clock_slack_seconds": (300, 0, 3600),
    "judge_text_chars": (2000, 100, 100_000),  # of a notice item's text in its judgment request
    "judge_products": (8, 1, 100),  # the products its CVE records name, in that request
    # Of the Incident's CVEs, products and record descriptions, in the judgment of an item naming it in passing.
    "passing_incident_chars": (2000, 100, 100_000),
    # Of the item's sentences naming the Incident's CVEs, the text nearest them and its opening, in that judgment; the
    # kept copy's 44 pairs need at most 2,632 for their naming sentences alone; 28 of the 42 asked fit whole.
    "passing_text_chars": (10_000, 100, 100_000),
    # One product name under two vendors that one record lists together is one Product only in a record of at most
    # this many Products (`naming.product_aliases`); 1: never so.
    "co_listed_max": (20, 1, 1000),
    # The Summarizer's checks' rule numbers. A fact of the page sheets (a fixed row, a name, the upstream project, the
    # component's word pair) stands on this many hosts; 1 would let one page alone make it.
    "sheet_hosts": (2, 2, 10),
    # A name-looking word this many of the Incident's Mention titles carry goes into its titles; one alone gave
    # advisory titles as names.
    "coined_name_titles": (2, 2, 20),
    # A report of attacks stands unless a denial is among the words before it in its clause, or a hedge among these.
    "attack_denial_words": (10, 1, 50),
    "attack_hedge_words": (5, 1, 50),
    # The Publisher's: an Incident's page is written while it was first seen within these days (the site's PAGE_DAYS,
    # `web/board.mjs`; its pages answer 410 after them).
    "page_days": (90, 1, 3650),
    # The keep record: a page the sitemaps listed stays on the site this long after first seen, frozen past
    # `page_days` (the site's PAGE_KEEP_DAYS, `web/board.mjs`); its row maps its CVEs that long. At least `page_days`.
    "page_keep_days": (365, 1, 3650),
    # The Board's files: the months hold the Board's Incidents first seen within `page_days` (the site's one window,
    # `web/board.mjs` `PAGE_DAYS`), the week file the last `recent_days` (the site's seven, `web/board.mjs`); written
    # every `sweep_minutes` (the site's "refreshed every 10 minutes", `web/llms.txt`), well under the hour after which
    # the site calls the Board stale (`web/app.mjs`), with its 30-second check and the upload between.
    "recent_days": (7, 1, 90),
    # rows.json holds whole the newest `rows_whole_newest` on the Board and the week's `highlights` (the site's
    # HIGHLIGHTS, `web/board.mjs`), picked among those published in the last `highlight_days` (its seven).
    "rows_whole_newest": (100, 0, 10000),
    # rows.json, the Board's first file: the newest `rows_first` of the week by first seen, to the end of the day the
    # count falls in, and the Highlights; the older days the site reads from board/days/. Its top means the whole
    # week: set so at a deploy until the site reads the day files, then lowered. A row whole by rank is light past
    # `rows_whole_bytes` (its page this pass's document).
    "rows_first": (500, 1, 1_000_000),
    "rows_whole_bytes": (50_000, 1_000, 100_000_000),
    "highlights": (20, 0, 100),
    "highlight_days": (7, 1, 90),
    # The Highlights score: its base times this, the well-known tier's weight if corroborated, the urgency of an
    # attacked row or else a highest one, recency (this weight, halved every this many days), the stamped attention;
    # less the penalty for each row chosen that is the same. A known product with no tier counts as this tier. Each is
    # the site's own number (`web/board.mjs`): changed here alone, rows.json's whole rows are not the site's
    # Highlights.
    "highlight_base_times": (5, 0, 100),  # highlightScore's 5
    "highlight_tier_1": (14, 0, 100),  # WIDE_USE[1]
    "highlight_tier_2": (10, 0, 100),  # WIDE_USE[2]
    "highlight_tier_3": (5, 0, 100),  # WIDE_USE[3]
    "highlight_known_tier": (3, 1, 3),  # tierOf's 3
    "highlight_urgent_attacked": (12, 0, 100),  # highlightScore's 12
    "highlight_urgent_highest": (3, 0, 100),  # highlightScore's 3
    "highlight_recency": (15, 0, 100),  # RECENCY
    "highlight_half_life_days": (2, 0.1, 30),  # HALF_LIFE_DAYS
    "highlight_penalty": (10, 0, 100),  # SAME_PENALTY
    "sweep_minutes": (10, 1, 50),
    # One pass spends at most this on the writes of the documents (the Incidents' pages, the check documents, the day
    # lists, the sitemaps' months, the CVE map and the indexes naming them); the next goes on where it stopped. The
    # Board's files and the status are written in every pass, so a change of the documents' form never holds the
    # site's "last updated". The status says the time its pass began, so it lands this old and the Board's own files'
    # writes older: far under the hour after which the site calls the Board stale, with the longest sweep (50 minutes)
    # too.
    "bulk_seconds": (120, 1, 600),
    # The link-preview cards: the most drawn and written in one whole pass, the newest first seen first; the rest in
    # later passes; 0 draws none.
    "cards_per_pass": (200, 0, 10_000),
    # Above the longest sweep by an hour at least.
    "delete_jump_hours": (48, 2, 8760),
    # And a pass that would delete more than `delete_share` of a kind (the page files, the keep record, the months, the
    # check documents, the day lists, the month maps, the CVE map; today's: half) holding at least `delete_least`
    # withholds that kind's deletes.
    "delete_least": (2, 1, 10000),
    "delete_share": (0.5, 0.05, 0.95),
    # How long the Publisher's one IndexNow post a sweep may take, and the most addresses it may hold (a page is two,
    # its Korean and its English address); the rest wait for the next.
    "indexnow_deadline_seconds": (10, 1, 120),
    "indexnow_urls": (10_000, 2, 10_000),
    # The site's bucket: the quality of the brotli paths' compression; how long a browser or the bucket's domain may
    # keep an object (the page checks status.json every 30 s); how long one request may take to connect and to answer;
    # how many times the client tries one request.
    "brotli_quality": (10, 0, 11),
    "cache_seconds": (30, 0, 86400),
    "bucket_deadline_seconds": (30, 1, 300),
    "bucket_tries": (3, 1, 10),
    # With the bucket refusing or out of reach, how long before the service tries again.
    "target_wait_seconds": (60, 1, 3600),
    # board/products.json: the Products of the Board's Incidents first seen in the last `picker_days` (the site's
    # 90, `web/board.mjs` `productList`); board/others.json: a Product's Board Incidents published in the last
    # `others_days` (its 30), only counts of `others_least` or more (its 2). Both read the Board's files' Incidents,
    # so neither may pass `page_days` (the Publisher refuses to start).
    "picker_days": (90, 1, 3650),
    "others_days": (30, 1, 3650),
    "others_least": (2, 1, 100),
    # check/p: a product page with fewer Incidents is thin (the site's PRODUCT_PAGE_MIN, `edge/product.mjs`): no
    # page stands for another's list under it, and the sitemap leaves it out.
    "product_page_min": (3, 1, 100),
    "sitemap_sites": (3, 1, 100),
    # board/feed.json (/feed.xml): the newest search-worthy Incidents, whole; board/feed-all.json (/feed/all.xml): the
    # newest Board Incidents as light entries.
    "feed_limit": (200, 1, 2000),
    "feed_all_limit": (600, 1, 5000),
    # A light entry (the check documents, the day lists, board/feed-all.json): the first this many of its CVE IDs, and
    # `cve_count` (the site shows what an entry carries, `edge/product.mjs` `cveText`).
    "cves_shown": (5, 1, 100),
    # The EPSS rise: a rise of the Processor's risers is shown while it is this much or more, from the day it rose for
    # this many days, and today's score is still its score before it plus this much or more.
    "epss_rise": (0.2, 0.01, 1),
    "epss_rise_days": (7, 1, 90),
    # The Processor's, where it makes the distribution rows: an Ubuntu notice's fix shows until the VEX file is read
    # this long after the notice.
    "notice_hours": (24, 1, 720),
    # Numbers that were written in the code: each changes what is asked of the model, what is stored, or when. A cut
    # that only shortens a log line or an alert stays a constant of the code.
    "retry_limit_pages": (2, 1, 20),  # a Summary with more page texts is asked with max_tokens_retry from its first try
    "title_line_chars": (300, 50, 5000),  # of an Incident's brief text in a quick titles request
    "reason_chars": (400, 100, 5000),  # of the reason of a refused or failed try, kept and sent back with the next try
    "review_quote_chars": (70, 10, 1000),  # of each quote of a review's finding in that reason
    "review_problem_chars": (110, 10, 1000),  # of the finding's problem sentence; one finding fits reason_chars
    "score_reach_chars": (400, 0, 10_000),  # how far back from a score on an advisory page its CVE ID is looked for
    "score_tail_chars": (300, 0, 10_000),  # how far after a score its vector and its version are looked for
    "product_word_chars": (4, 1, 50),  # a word of a product's name this long or longer picks a long page's sentences
}
REVIEW_FRAME = 60  # around a finding's problem and its two quotes in the reason: the opening words, its field, the marks
# A Source's own values, [[source]]: (minimum, maximum). The widest window one read may ask for has no default: none.
PER_SOURCE = {"interval_seconds": NUMBERS["interval_seconds"][1:], "window_max_seconds": (60, 10_368_000),
              "window_overlap_seconds": NUMBERS["window_overlap_seconds"][1:],
              # For a Source asked the same span at every read: its answers are kept as a chain, each kept read
              # overlapping the next by this, or by half its span where that is less (no default: without it every
              # answer is kept `keep_days`).
              "chain_overlap_seconds": (60, 43200),
              "pages_per_read": NUMBERS["pages_per_read"][1:],
              # A documented limit of its host's that counts this Source's requests apart from the host's own,
              # requests per window, both or neither: see `buckets`.
              "bucket_requests": (1, 1_000_000), "bucket_window_seconds": (1, 86400),
              # A change-list's lookup asked once more this long after its answer (Red Hat's API may lag its list):
              # only on a change-list (`lookups`), no default: none.
              "lookup_again_seconds": (60, 86400)}
# A host's own values, [host."name"]: (minimum, maximum). A documented limit is requests per window, both or neither.
# A host's own `host_requests_at_once`: that many requests start together, then its gap. OF_EVERY_HOST: values written
# at the top for every host that a host may also have its own of, in the same range.
OF_EVERY_HOST = ("host_requests_at_once", "deadline_seconds", "size_cap_bytes", "retry_after_max_seconds",
                 "refused_hold_seconds", "asked_refusals", "asked_rest_seconds", "asked_failing_rest_seconds",
                 "limit_share", "alert_after_refusals")
PER_HOST = {"gap_seconds": (0.1, 600), "limit_requests": (1, 1_000_000), "limit_window_seconds": (1, 86400),
            **{name: NUMBERS[name][1:] for name in OF_EVERY_HOST}}
# A host's key, [host."name"]: the request header it goes in, the environment variable that holds it, and what is
# written before it in the header ("Bearer "). The key itself is never in the settings file.
HOST_TEXTS = ("key_header", "key_env", "key_prefix")
STRIP = "page_strip"  # the Processor's: patterns, at the top for every page and in [host."name"] for that host's
# The Processor's, in [host."name"]: where that host's pages, as received, state the time they were published (a
# pattern whose one group holds it). A notice of a notice Source is dated by it.
PUBLISHED = "page_published"
# The Processor's and the Summarizer's, in [host."name"]: `own_pages = false` for a host whose addresses have no page
# of their own (a forum: a post's address answers its thread's whole page, many posts of several days). No address of
# it is asked as an entry's page or named for a Summary: the page would give an entry its neighbours' CVEs as keys and
# put their words before the model. What is kept as the page of a post's address is the post's own text, written by
# the Processor (`Linking.whole`). The Fetcher's: no redirect from another host is followed onto it (an address
# elsewhere that moves onto a post's would be answered with the thread's page). A Source read as a thread's posts
# needs it of its host.
OWN_PAGES = "own_pages"
# [[source]] cves_from = "title": the Processor reads the CVEs of the Source's items from their titles only, not from
# their text or pages (Chrome's release posts list every CVE of the release and of releases before; the records join
# the post by the address they cite). Left out: title, text and page.
# What a Source is to the Processor, [[source]] kind. The Fetcher needs none; the Processor does not start while a
# Source has none.
KINDS = ("notice", "cve-list", "attack-listing", "nvd", "mailing-list", "national-notice", "round-up", "news",
         "stories", "repositories", "facts", "change-list", "signal", "notice-log")
# A distribution's signal: a change list names the CVEs whose files changed, a signal says only that something did.
# Each has its lookup: an address with {cve}, {year} or (a change list's) {path}, and the reader of its answer.
SIGNALS = ("change-list", "signal")
LOOKUP_READERS = ("redhat", "suse", "ubuntu-vex", "ubuntu-cve")
FEED_KINDS = ("notice", "news", "mailing-list", "national-notice", "round-up")  # the kinds whose answers are a feed's entries
# What a Source of those kinds may name as its `reader`; left out: "feed". "list": a list page that is a table, read by
# its `columns`; "headings": a list page whose day is a heading above a list of links (Mozilla's); "months": a list page
# of links under a year's heading and a month's name, which gives no day (Atlassian's); "posts": a forum thread's
# page, each post an entry (Proxmox's).
READERS = ("feed", "sonicwall", "list", "headings", "months", "posts")
# What a facts Source may name as its `reader`; left out: the distributions' JSON.
FACT_READERS = ("epss", "nuclei", "github-advisories")
COLUMNS = ("title", "address", "day")  # what a list page's entry names a column of its table for (`columns`, from 1)
PATHS = {"store": "fetcher.sqlite", "log_dir": "log"}
# Lists kept by hand, each a file beside this one, read when its program starts (the others only take the name): the
# Processor's words that let a story through, the Summarizer's hosts whose pages are never named, its hosts whose
# every page is news, its well-known products (a step of its order), the known vendors (key: name; the one
# file: the Publisher puts it in its target, the site's copy), the CNAs whose notices it knows by hand (coordinators, CNAs filing under another name), and the
# Processor's table of distributions (releases, pages, states, credits).
LISTS = ("story_words", "unreadable_hosts", "news_hosts", "well_known", "vendors", "cnas", "distributions",
         "libraries")  # the Summarizer's list that decides `library` before the model (products.libraries)
# Who asks, sent with every request. The contact has no default: the operator names one or the program does not start.
# Not "...-Fetcher": Akamai (Oracle, OpenJDK) answers 403 and Apple 429 to a name holding that word (measured 11-26).
TEXTS = {"client": "PatchTicker/0.1", "contact": None}
# The Summarizer's: the model it asks (a model id) and how hard the model thinks (one of EFFORTS); who writes a
# Summary (one of WRITERS), and how hard the model thinks for v3's draft and for its mend.
MODEL = {"model": "claude-haiku-5-5", "effort": "low", "summary_writer": "today", "effort_v3": "low",
         "effort_v3_mend": "medium"}
# The Summarizer's word lists, written in this file: an input holding none of `fix_absent_words` (any case) says nothing of
# a fix being absent or still to come, and a reply opening "There is no fix yet." on it gets the line for a silent input.
WORDS = {"fix_absent_words": ("no fix", "not fixed", "unfixed", "unpatched", "no patch", "patched versions none", "not yet",
                              "awaits", "awaiting", "until a fix", "not plan", "cannot be updated", "has not been", "will be fixed", "will be released", "is not available",
                              "no fixed", "no solution", "0-day", "zero-day", "no verified fix",
                              "impossible to update", "unmaintained", "proposed patch", "no known fix",
                              "not responded", "has not responded")}
EFFORTS = ("low", "medium", "high")
WRITERS = ("today", "v3")  # "v3": both languages in one reply, checked by code, sent back once with the faults found
# The Summarizer's switches, true or false: whether a checked Summary is reviewed before it is stored; whether the
# Incidents that are no candidates go by Message Batch; whether the per-CVE lines past a group Summary's own do.
SWITCHES = {"review": True, "batch": False, "batch_lines": True, "judge_notices": False,
            # Whether a written item is judged about its Incident or naming its CVE only in passing.
            "judge_passing": False,
            # The Publisher's: whether it tells IndexNow of the pages written, every sweep_minutes at most (its key
            # FETCHER_INDEXNOW_KEY); off, so a test target never posts.
            "indexnow": False,
            # Whether it writes the site's bucket (FETCHER_R2_ENDPOINT, FETCHER_R2_ACCESS_KEY_ID,
            # FETCHER_R2_SECRET_ACCESS_KEY, FETCHER_R2_BUCKET); off, a folder.
            "bucket": False}
# The Publisher's paths stored brotli in the bucket: Board files only, never one the site's functions read (they read
# the bucket raw, edge/shared.mjs readJson). One that ends in "/" is a folder of them: every file under it (the day
# files, board/days/).
BROTLI_PATHS = ("board/recent.json", "board/rows.json", "board/days/")
EDGE_READ = {"board/others.json", "board/feed.json", "board/feed-all.json"}
BROTLI_PATH = re.compile(r"board/[a-z0-9][a-z0-9._-]*(\.json|/)")
# The Publisher's: the addresses the links in the published files begin with, the site's and its data's (a test run's
# pages must not send a reader to the live site). The code writes "/<path>" after each: neither ends in a slash. The
# site's is a scheme and a host (and a port) only: IndexNow's post takes its host from what follows "//".
ADDRESSES = {"site_address": "https://patchticker.com", "data_address": "https://data.patchticker.com"}
ORIGIN = r"https?://(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?"
ADDRESS_FORMS = {"site_address": (re.compile(ORIGIN), "http:// or https://, a host, and a port at most"),
                 "data_address": (re.compile(ORIGIN + r"(?:/(?!\.\.?(?:/|$))[A-Za-z0-9._~-]+)*"),
                                  "http:// or https://, a host, a port and a path at most, no slash at its end")}


class SettingsError(ValueError):
    pass


# Counts: a value with a fraction or an exponent (2e8) is refused, not rounded.
WHOLE = {"attention_repos_from", "rows_first", "rows_whole_bytes", "pages_per_read", "size_cap_bytes", "requests_at_once", "dead_turns", "alert_after_failures",
         "alert_after_refusals", "log_days",
         "markdown_min_characters", "markdown_max_bytes", "pdf_max_pages", "pdf_max_characters", "limit_requests", "gather_min_cves", "unreadable_alert_after", "reread_tries", "emptied_entries", "emptied_alert_after",
         "bucket_requests",
         "record_tries", "lookup_tries", "epss_history_days", "epss_mass_movers", "host_requests_at_once", "asked_at_once", "asked_refusals", "disk_free_alert_bytes",
         "max_tokens", "max_tokens_retry", "max_tries", "max_summaries", "titles_per_request", "error_alert_after", "summaries_at_once", "buzz_points", "pages_per_summary", "page_chars",
         "mentions_listed", "cves_in_full", "other_cves_chars", "same_event_candidates",
         "max_tokens_group", "max_tokens_titles", "max_tokens_v3", "max_tokens_v3_mend",
         "lines_per_request",
         "lines_rounds", "sheet_gate_pages", "sheet_max_cves", "sheet_pages", "sheet_page_chars", "review_max_chars",
         "page_opening_sentences", "page_neighbour_chars", "page_own_chars", "page_section_chars", "same_event_address_chars", "same_event_title_chars",
         "same_event_products_chars", "same_event_affected_chars", "same_event_cve_candidates", "sheet_min_chars", "batch_min", "batch_days", "batch_max", "judge_text_chars",
         "judge_products", "passing_incident_chars", "passing_text_chars",
         "co_listed_max", "sheet_hosts", "coined_name_titles", "attack_denial_words",
         "attack_hedge_words", "page_days", "page_keep_days", "notice_hours",
         "picker_days", "others_days", "others_least",
         "product_page_min", "feed_limit", "feed_all_limit", "cves_shown", "indexnow_urls", "sitemap_sites",
         "highlight_known_tier",
         "epss_rise_days",
         "delete_jump_hours", "delete_least",
         "brotli_quality", "body_zlib_level", "cache_seconds", "bucket_deadline_seconds", "bucket_tries",
         "cards_per_pass", "past_pause_waiting"}


def number(name, value, low, high, where=""):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise SettingsError(f"{where}{name} = {value!r}: not a number")
    if name in WHOLE and not isinstance(value, int):
        raise SettingsError(f"{where}{name} = {value!r}: not a whole number")
    if not low <= value <= high:
        raise SettingsError(f"{where}{name} = {value!r}: outside {low} to {high}")
    return value


def text(name, value, where=""):
    """A value that goes into a request header: one line of plain characters."""
    if value is None:
        raise SettingsError(f"{where}{name}: not set")
    if not isinstance(value, str) or not value.strip() or not value.isascii() or not value.isprintable():
        raise SettingsError(f"{where}{name} = {value!r}: not one line of plain text")
    return value


def address(name, value):
    """An address a link of the Publisher's begins with (ADDRESSES), in the form of ADDRESS_FORMS."""
    form, said = ADDRESS_FORMS[name]
    try:
        if not isinstance(value, str) or not form.fullmatch(value):
            raise ValueError
        urlsplit(value).port  # a port past 65535 raises
    except ValueError:
        raise SettingsError(f"{name} = {value!r}: not {said}") from None
    return value


def patterns(name, value, where=""):
    """A list of patterns (page_strip): what each matches is taken out of a page's text before it is hashed and kept."""
    if not isinstance(value, list) or not all(isinstance(one, str) for one in value):
        raise SettingsError(f"{where}{name} = {value!r}: not a list of patterns")
    made = []
    for one in value:
        try:
            made.append(re.compile(one, re.MULTILINE))
        except re.error as error:
            raise SettingsError(f"{where}{name}: {one!r} is no pattern ({error})") from None
    return made


def table(entry, ranges, where, also=()):
    """One [[source]] or [host."name"] table: its numbers checked, anything unknown refused."""
    for key in entry:
        if key not in ranges and key not in also:
            raise SettingsError(f"{where}{key}: no such setting")
    return {key: number(key, entry[key], *ranges[key], where) for key in ranges if key in entry}


def lookups(entry, where):
    """A Source's part in the distributions' lookups: `gate` (a CVE its data knows may be looked up), and for a
    signal its lookup and the reader of the lookup's answer; `lookup_once`, asked once when a lookup starts."""
    gate = entry.get("gate", False)
    if not isinstance(gate, bool):
        raise SettingsError(f"{where}gate = {gate!r}: true or false")
    if gate and entry.get("kind") != "facts":
        raise SettingsError(f"{where}gate: only on a facts Source")
    own = {"gate": gate}
    signal = entry.get("kind") in SIGNALS
    for key in ("lookup", "lookup_once"):
        address, reader = entry.get(key), entry.get(f"{key}_reader")
        if (address is None) != (reader is None):
            raise SettingsError(f"{where}{key} and {key}_reader go together")
        if address is None:
            if key == "lookup" and signal:
                raise SettingsError(f"{where}a {entry['kind']} needs its lookup")
            continue
        if not signal:
            raise SettingsError(f"{where}{key}: only on a {' or '.join(SIGNALS)}")
        try:  # filled as the Processor fills it: a name it does not give is refused here, not at every signal
            if not isinstance(address, str) or "{cve}" not in address and "{path}" not in address:
                raise ValueError
            address.format(cve="CVE-2026-0001", year="2026", path="2026/cve-2026-0001.json")
        except (ValueError, KeyError, IndexError):
            raise SettingsError(f"{where}{key} = {address!r}: an address with {{cve}} or {{path}}"
                                f" (and {{year}} at most)") from None
        if "{path}" in address and entry.get("kind") != "change-list":
            raise SettingsError(f"{where}{key}: {{path}} only on a change-list")
        if reader not in LOOKUP_READERS:
            raise SettingsError(f"{where}{key}_reader = {reader!r}: not one of {', '.join(LOOKUP_READERS)}")
        own[key], own[f"{key}_reader"] = address, reader
    if "lookup_again_seconds" in entry and entry.get("kind") != "change-list":  # its number: `PER_SOURCE`
        raise SettingsError(f"{where}lookup_again_seconds: only on a change-list")
    return own


def own_vendor(entry, where):
    """A notice Source's own vendor, as its CVE records spell it (`records.named`: lower case, a space an underscore):
    a name or a list of them. An item of its whose Incident's records name that vendor alone is settled an advisory
    with no request (`judging.own_vendor`). None written: frozenset(), and every item is asked."""
    written = entry.get("vendor")
    if written is None:
        return frozenset()
    if entry.get("kind") != "notice":
        raise SettingsError(f"{where}vendor: only on a notice Source")
    names = [written] if isinstance(written, str) else written
    keys = [" ".join(name.split()).lower().replace(" ", "_") if isinstance(name, str) else "" for name in names] \
        if isinstance(names, list) else []
    if not keys or not all(keys):
        raise SettingsError(f"{where}vendor = {written!r}: a name or a list of names")
    if any(":" in key for key in keys):
        raise SettingsError(f"{where}vendor = {written!r}: no colon (a record's vendor and product split on it)")
    return frozenset(keys)


class Settings:
    def __init__(self, path):
        path = Path(path)
        with path.open("rb") as file:
            raw = tomllib.load(file)
        sources, hosts = raw.pop("source", []), raw.pop("host", {})
        if not isinstance(sources, list) or not all(isinstance(entry, dict) for entry in sources):
            raise SettingsError("source: not a list of [[source]] tables")
        if not isinstance(hosts, dict) or not all(isinstance(entry, dict) for entry in hosts.values()):
            raise SettingsError(f"host: not [host.\"name\"] tables ({', '.join(map(str, hosts)) if isinstance(hosts, dict) else hosts})")
        self.strip_written = STRIP in raw  # left out: none, and the Processor's start says so
        self.strip = {None: patterns(STRIP, raw.pop(STRIP, []))}  # host: its patterns; None: those of every page
        for name in raw:
            if (name not in NUMBERS and name not in PATHS and name not in TEXTS and name not in MODEL and name not in LISTS and name not in WORDS
                    and name not in SWITCHES and name not in ADDRESSES and name not in ("brotli_paths", "past_from")):
                raise SettingsError(f"{name}: no such setting")
        self.numbers = {name: number(name, raw.get(name, spec[0]), *spec[1:]) for name, spec in NUMBERS.items()}
        if self.numbers["track_days_urgent"] < self.numbers["track_days"]:
            raise SettingsError(f"track_days_urgent = {self.numbers['track_days_urgent']!r}: under track_days "
                                f"({self.numbers['track_days']!r})")
        alive, idle, dead = (self.numbers[name] for name in ("alive_every_seconds", "idle_seconds", "dead_after_seconds"))
        if alive + idle >= dead:  # the Processor's sign of life must come before the Fetcher stops waiting for it
            raise SettingsError(f"alive_every_seconds = {alive!r} with idle_seconds = {idle!r}: not under"
                                f" dead_after_seconds ({dead!r})")
        for name in ("fetcher_silent_seconds", "summarizer_silent_seconds", "publisher_silent_seconds"):
            if alive + idle >= self.numbers[name]:  # or a part that is well would be told as silent
                raise SettingsError(f"{name} = {self.numbers[name]!r}: not over alive_every_seconds ({alive!r})"
                                    f" with idle_seconds ({idle!r})")
        if self.numbers["record_wait_seconds"] < self.numbers["record_retry_seconds"]:
            raise SettingsError(f"record_wait_seconds = {self.numbers['record_wait_seconds']!r}: under"
                                f" record_retry_seconds ({self.numbers['record_retry_seconds']!r})")
        if self.numbers["page_wait_seconds"] < self.numbers["page_retry_seconds"]:
            raise SettingsError(f"page_wait_seconds = {self.numbers['page_wait_seconds']!r}: under"
                                f" page_retry_seconds ({self.numbers['page_retry_seconds']!r})")
        if self.numbers["sheet_pages"] < self.numbers["pages_per_summary"]:
            raise SettingsError(f"sheet_pages = {self.numbers['sheet_pages']!r}: under"
                                f" pages_per_summary ({self.numbers['pages_per_summary']!r})")
        if self.numbers["sheet_gate_pages"] > self.numbers["sheet_pages"]:  # or no Incident would ever get a sheet
            raise SettingsError(f"sheet_gate_pages = {self.numbers['sheet_gate_pages']!r}: over"
                                f" sheet_pages ({self.numbers['sheet_pages']!r})")
        if self.numbers["candidate_score"] > self.numbers["urgent_score"]:  # or an urgent score would be no candidate's
            raise SettingsError(f"candidate_score = {self.numbers['candidate_score']!r}: over"
                                f" urgent_score ({self.numbers['urgent_score']!r})")
        if self.numbers["max_tokens_retry"] < self.numbers["max_tokens"]:
            raise SettingsError(f"max_tokens_retry = {self.numbers['max_tokens_retry']!r}: under"
                                f" max_tokens ({self.numbers['max_tokens']!r})")
        finding = self.numbers["review_problem_chars"] + 2 * self.numbers["review_quote_chars"] + REVIEW_FRAME
        if finding > self.numbers["reason_chars"]:
            raise SettingsError(f"review_quote_chars = {self.numbers['review_quote_chars']!r}: one finding"
                                f" (review_problem_chars, two quotes and {REVIEW_FRAME} more: {finding}) does not fit"
                                f" reason_chars ({self.numbers['reason_chars']!r})")
        if self.numbers["max_tokens_group"] < self.numbers["max_tokens"]:
            raise SettingsError(f"max_tokens_group = {self.numbers['max_tokens_group']!r}: under"
                                f" max_tokens ({self.numbers['max_tokens']!r})")
        self.words = {}
        for name, default in WORDS.items():
            listed = raw.get(name, list(default))
            if not isinstance(listed, list) or not all(isinstance(one, str) and one.strip() for one in listed):
                raise SettingsError(f"{name} = {listed!r}: not a list of words")
            self.words[name] = tuple(listed)
        self.client, self.contact = (text(name, raw.get(name, default)) for name, default in TEXTS.items())
        # The day (UTC) the program for past days starts with; none, the default: it asks nothing (`pipeline.past`).
        self.past_from = raw.get("past_from", "")
        try:
            if not isinstance(self.past_from, str) or (
                    self.past_from and date.fromisoformat(self.past_from).isoformat() != self.past_from):
                raise ValueError
        except ValueError:
            raise SettingsError(f"past_from = {self.past_from!r}: not a day written as 2026-11-28, nor empty") from None
        self.model = text("model", raw.get("model", MODEL["model"]))
        for name, known in (("effort", EFFORTS), ("summary_writer", WRITERS), ("effort_v3", EFFORTS),
                            ("effort_v3_mend", EFFORTS)):
            value = raw.get(name, MODEL[name])
            if value not in known:
                raise SettingsError(f"{name} = {value!r}: not one of {', '.join(known)}")
            setattr(self, name, value)
        for name, default in SWITCHES.items():
            value = raw.get(name, default)
            if not isinstance(value, bool):
                raise SettingsError(f"{name} = {value!r}: not true or false")
            setattr(self, name, value)
        if self.batch and self.summary_writer == "v3":  # its draft and mend go at once alone
            raise SettingsError('batch = true with summary_writer = "v3": v3 sends no Summary by Message Batch; set batch = false')
        self.brotli_paths = raw.get("brotli_paths", list(BROTLI_PATHS))
        if not isinstance(self.brotli_paths, list) or not all(
                isinstance(path, str) and BROTLI_PATH.fullmatch(path) and path not in EDGE_READ
                for path in self.brotli_paths):
            raise SettingsError(f"brotli_paths = {self.brotli_paths!r}: not a list of the Board's .json files the "
                                f"browser reads, or a folder of them ending in \"/\" (none of {', '.join(sorted(EDGE_READ))})")
        for name, default in ADDRESSES.items():
            setattr(self, name, address(name, raw.get(name, default)))
        for name in PATHS:
            if name in raw and (not isinstance(raw[name], str) or not raw[name].strip()):
                raise SettingsError(f"{name} = {raw[name]!r}: not a file's name")
        self.store, self.log_dir = (path.parent / raw.get(name, default) for name, default in PATHS.items())
        for name in LISTS:  # none named: an empty list (no story let through by a word, no host left unread, nothing well known)
            listed = raw.get(name)
            if listed is not None and (not isinstance(listed, str) or not listed.strip()):
                raise SettingsError(f"{name} = {listed!r}: not a file's name")
            setattr(self, name, path.parent / listed if listed else None)
        self.sources = {}
        for entry in sources:
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise SettingsError("a source has no name")
            where = f"source {name!r}: "
            if name in self.sources:
                raise SettingsError(f"{where}named twice")
            if not isinstance(entry.get("address"), str):
                raise SettingsError(f"{where}no address")
            own = table(entry, PER_SOURCE, where, ("name", "address", "paging", "kind", "cves_from", "vendor",
                                                   "conditional", "gate", "lookup", "lookup_reader", "lookup_once",
                                                   "lookup_once_reader", "reader", "columns",
                                                   "date_only"))
            if entry.get("kind") is not None and entry["kind"] not in KINDS:
                raise SettingsError(f"{where}kind = {entry['kind']!r}: no such kind")
            if ("bucket_requests" in own) != ("bucket_window_seconds" in own):
                raise SettingsError(f"{where}bucket_requests and bucket_window_seconds go together")
            reader = entry.get("reader")
            named = READERS if entry.get("kind") in FEED_KINDS else FACT_READERS if entry.get("kind") == "facts" else None
            if reader is not None and named is None:
                raise SettingsError(f"{where}reader: only on a Source whose answers are a feed's entries or on a facts"
                                    " Source")
            if reader is not None and reader not in named:
                raise SettingsError(f"{where}reader = {reader!r}: not one of {', '.join(named)}")
            columns = entry.get("columns")
            if columns is not None and reader != "list":
                raise SettingsError(f'{where}columns: only with reader = "list"')
            if reader == "list":
                if not isinstance(columns, dict) or sorted(columns) != sorted(COLUMNS):
                    raise SettingsError(f"{where}columns: a list page's entry names its title's, address's and day's "
                                        "columns, each by its number in the table from 1")
                for key, value in columns.items():
                    if type(value) is not int or not 1 <= value <= 50:
                        raise SettingsError(f"{where}columns: {key} = {value!r}: a whole number from 1 to 50")
            # The feed writes a day with no time: its entries are dated when first seen.
            date_only = entry.get("date_only", False)
            if not isinstance(date_only, bool):
                raise SettingsError(f"{where}date_only = {date_only!r}: not true or false")
            if "date_only" in entry and entry.get("kind") not in FEED_KINDS:
                raise SettingsError(f"{where}date_only: only on a Source whose answers are a feed's entries")
            vendor = own_vendor(entry, where)
            if entry.get("cves_from", "title") != "title":
                raise SettingsError(f"{where}cves_from = {entry['cves_from']!r}: only \"title\" (or the line left out)")
            overlap = own.get("window_overlap_seconds", self.numbers["window_overlap_seconds"])
            if own.get("window_max_seconds", math.inf) <= overlap:  # such a window would walk backwards for ever
                raise SettingsError(f"{where}window_max_seconds = {own['window_max_seconds']!r}: not above "
                                    f"window_overlap_seconds ({overlap})")
            kind = entry.get("paging")
            if kind is not None and kind not in paging.KINDS:
                raise SettingsError(f"{where}paging = {kind!r}: no such paging kind")
            try:
                windowed = bool(paging.placeholders(entry["address"]))
            except ValueError as error:
                raise SettingsError(f"{where}address: {error}") from None
            # "Changed since?": only of an answer that is the whole of what the Source says. A 304 to the first page
            # of a paged read, or to one window, says nothing of the rest.
            conditional = entry.get("conditional", False)
            if not isinstance(conditional, bool):
                raise SettingsError(f"{where}conditional = {conditional!r}: true or false")
            if conditional and (kind is not None or windowed):
                raise SettingsError(f"{where}conditional: not on a paged or windowed Source")
            self.sources[name] = {"address": entry["address"], "paging": kind, "windowed": windowed,
                                  "kind": entry.get("kind"), "cves_from": entry.get("cves_from"), "vendor": vendor,
                                  "conditional": conditional, "reader": reader, "columns": columns,
                                  "date_only": date_only} | own | lookups(entry, where)
        self.hosts, self.published = {}, {}  # published: host to its compiled page_published
        for written, entry in hosts.items():
            where = f"host {written!r}: "
            name = host_of(f"https://{written}")  # spelled as a request's host is: case, a trailing dot, the port
            if not name or name in self.hosts:
                raise SettingsError(f"{where}{'not a host' if not name else 'written twice'}")
            own = self.hosts[name] = table(entry, PER_HOST, where, HOST_TEXTS + (STRIP, PUBLISHED, OWN_PAGES))
            if OWN_PAGES in entry:
                if entry[OWN_PAGES] is not False:
                    raise SettingsError(f"{where}{OWN_PAGES} = {entry[OWN_PAGES]!r}: false, or the line left out")
                if "limit_requests" in entry:
                    # A host with a documented limit is asked by its own addresses and no redirect onto it is
                    # followed, its own neither (pacing knows the host that was asked); a thread is read at an
                    # address that moves to its last page.
                    raise SettingsError(f"{where}{OWN_PAGES} = false does not go with limit_requests: no redirect is"
                                        " followed onto a host with a documented limit, its own neither")
                own[OWN_PAGES] = False
            self.strip[name] = patterns(STRIP, entry.get(STRIP, []), where)
            if PUBLISHED in entry:
                said = f"{where}{PUBLISHED}: a pattern with one group, which holds the time the page says it was published"
                try:
                    self.published[name] = re.compile(entry[PUBLISHED])
                except (re.error, TypeError):
                    raise SettingsError(said) from None
                if self.published[name].groups != 1:
                    raise SettingsError(said)
            if ("limit_requests" in own) != ("limit_window_seconds" in own):
                raise SettingsError(f"{where}limit_requests and limit_window_seconds go together")
            if "limit_requests" in own and "host_requests_at_once" in own:  # several at once would pass the limit
                raise SettingsError(f"{where}host_requests_at_once goes with a gap, not with a documented limit")
            own.update({key: text(key, entry[key], where) for key in HOST_TEXTS if key in entry})
            if ("key_header" in own) != ("key_env" in own) or ("key_prefix" in own and "key_header" not in own):
                raise SettingsError(f"{where}key_header and key_env go together, key_prefix only with them")
        for name, source in self.sources.items():
            host = host_of(source["address"])
            if source["reader"] == "posts" and self.hosts.get(host, {}).get(OWN_PAGES) is not False:
                raise SettingsError(f'source {name!r}: reader = "posts" needs [host."{host}"] {OWN_PAGES} = false'
                                    " (a post's address answers its thread's whole page: none is asked as a page)")
        self.buckets()

    def buckets(self):
        """A Source that names a bucket of its host's (`bucket_requests` per `bucket_window_seconds`) asks at most its
        `pages_per_read` a read, its reads at least its `interval_seconds` apart (`Fetcher.done`). So a window of the
        bucket's holds at most (window / interval, rounded up, + 1) of its reads: one each interval, and the one under
        way when the window begins. Every Source of one host that names it counts together, and together they stay
        inside `limit_share` of it, or the program does not start. The program for past days asks such a Source out of
        the same bucket, and how those requests count in it is a question still open: the two are refused together
        until it is answered (the Source ships off)."""
        named = {}
        for name, source in self.sources.items():
            if "bucket_requests" in source:
                named.setdefault(host_of(source["address"]), []).append(name)
        for host, names in named.items():
            where = f"source {', '.join(map(repr, names))}: "
            buckets = {(self.sources[name]["bucket_requests"], self.sources[name]["bucket_window_seconds"])
                       for name in names}
            if len(buckets) > 1:
                raise SettingsError(f"{where}the Sources of one host name one bucket (bucket_requests,"
                                    " bucket_window_seconds)")
            ((requests, window),) = buckets
            most = sum((math.ceil(window / self.number("interval_seconds", name)) + 1)
                       * self.number("pages_per_read", name) for name in names)
            allowed = requests * self.of_host("limit_share", host)
            if most > allowed:
                raise SettingsError(f"{where}up to {most} requests in {window:g} s, over {allowed:g} (limit_share of"
                                    " bucket_requests)")
        if self.past_from and named:
            raise SettingsError(f"past_from = {self.past_from!r}: the program for past days would ask "
                                f"{', '.join(repr(name) for names in named.values() for name in names)} out of its"
                                " bucket, and how those requests count in it is a question still open: until"
                                " it is answered, no past day is asked beside a Source that names a bucket")

    def unasked(self, host):
        """Why no address of this host is asked as a page (an entry's, or one named for a Summary), or None: "limited",
        a documented limit (an API whose answers are Sources', and the limit is theirs); "no_page", its addresses have
        no page of their own (`own_pages = false`)."""
        own = self.hosts.get(host, {})
        return "limited" if "limit_requests" in own else "no_page" if own.get(OWN_PAGES) is False else None

    def page_strip(self, host):
        """The patterns for a page of this host: those of every page, then the host's own."""
        return self.strip[None] + self.strip.get(host, [])

    def page_published(self, host):
        """The pattern that finds the time a page of this host says it was published, or None."""
        return self.published.get(host)

    def number(self, name, source=None):
        return self.sources.get(source, {}).get(name, self.numbers[name])

    def of_host(self, name, host):
        """A value a host may have its own of: the host's, else the one for every host."""
        return self.hosts.get(host, {}).get(name, self.numbers[name])

    def at_once(self, host):
        """How many requests may be out to the host at once: its own count, else the one for every host."""
        return self.of_host("host_requests_at_once", host)
