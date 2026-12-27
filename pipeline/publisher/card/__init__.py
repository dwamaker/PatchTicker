"""An Incident page's link-preview card: one PNG, 1200x630,
a page and a language, at `og/<lang>/<slug>.png`. Its sizes, colours and spacing are the numbers below, in CSS
pixels. What the card shows is the page's document as it is written, nothing worked out again (`inputs`); `draw` makes
the picture of those values alone, so their hash stands for the picture's (`Tables.put`).

Drawn at twice the size and scaled down (smooth arcs and dashes); `foot.png`, the mock's footer strip as Chrome drew
it (the logo and "Patch Ticker"), pasted under it after scaling. Pillow's BASIC layout, named, so every machine draws
the same: no kerning, no tabular digits, no letter-spacing (accepted departures). Pretendard 1.3.9
(`fonts/SOURCE.txt`)."""

import datetime
import functools
import io
import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from pipeline.document import SITE_TIME
from pipeline.publisher.highlights import published_at

# The drawing's version, in each card's hash beside the values: a change of the drawing (or of a file below) draws
# every card again. The code's own, not a setting.
VERSION = 2  # 2: `foot.png` without the address
LANGS = ("ko", "en")  # a /ja/ page uses the en card (the site's `searchLang`)
HERE = Path(__file__).parent
KST = datetime.timezone(datetime.timedelta(hours=9))  # the ko card's day (fixed: no tz data needed)

# The site's words (`web/board.mjs` WORDS), each under the key it mirrors.
WORDS = {"ko": {"levels": {"highest": "긴급", "high": "위험", "notice": "참고"}, "kevReason": "공격 발생",
                "vendorRating": "제조사 등급", "unratedWhy": "점수 대기", "more": "외 {}건"},
         "en": {"levels": {"highest": "Urgent", "high": "Elevated", "notice": "Notice"}, "kevReason": "Attacked",
                "vendorRating": "Vendor rating", "unratedWhy": "Score pending", "more": "+{} more"}}

# The mock's numbers (CSS pixels of the 1200x630 card) and colours (the site's dark tokens): the design's, not settings.
SCALE = 2
WIDTH, HEIGHT, FOOT = 1200, 630, 518  # the footer strip is pasted at y 518
BG, INK, INK_2, INK_3, RULE_2 = "#121417", "#ececec", "#a8afb7", "#8c949d", "#3a4048"
BADGES = {"highest": ("#5b2b28", "#ffaea7"), "high": ("#453a1c", "#eec448"), "notice": ("#323940", "#bdc5ce")}
DASHED_BADGE = "#9aa3ad"
KEV = "#ff6b62"
ARCS = ((9, "#c9303a"), (7, "#c29900"), (0, "#5a6570"))  # the site's `cvssRating` cuts: critical, high, else
# `.body`: left 64, right 64, top 52, bottom 148; the gauge 280 wide, 56 before the text column
MIDDLE = 52 + (HEIGHT - 52 - 148) / 2
GAUGE_X = 64 + 280 / 2
TEXT_X, TEXT_W = 64 + 280 + 56, WIDTH - 64 - (64 + 280 + 56)
# The gauge's SVG is 40 units over 280 px: the track and the arc at r 17, stroke 3.5; the dashed circle at r 19.09,
# stroke 1.82, 24 dashes (pathLength 48, dasharray 1 1); every one from 12 o'clock, clockwise.
UNIT = 280 / 40
RING_R, RING_W = 17 * UNIT, 3.5 * UNIT
DASH_R, DASH_W, DASHES = 19.09 * UNIT, 1.82 * UNIT, 24
# Pretendard's line box: ascent 1950, descent 494 of 2048 units (`line-height: normal`, and the base of every line).
ASCENT, DESCENT = 1950 / 2048, 494 / 2048
WEIGHTS = {500: "Medium", 600: "SemiBold", 700: "Bold", 800: "ExtraBold"}


def inputs(made, lang):
    """What the card of a page's document shows in `lang`, as the document writes it, with the drawing's version: the
    values `draw` reads and nothing else. The risk word by `level`; beside it 공격 발생 when attacked, else with no
    score the vendor's rating or score pending (and the badge dashed), else nothing; the first CVE and how many more;
    the title of the language; the day (`day`). No font is measured here: every whole pass reads it for every page,
    and `draw` lays the title out (`title_fit`, a function of the title and `VERSION`)."""
    words, cvss, cves = WORDS[lang], made.get("cvss"), made["cves"]
    why = "kevReason" if made["attacked"] else None if cvss is not None else (
        "vendorRating" if made.get("provisional_level") else "unratedWhy")
    return {"version": VERSION, "lang": lang, "level": made["level"], "word": words["levels"][made["level"]],
            "why": words[why] if why else None, "kev": bool(made["attacked"]),
            "dashed": cvss is None and not made["attacked"], "cvss": cvss, "cve": cves[0] if cves else None,
            "more": words["more"].format(len(cves) - 1) if len(cves) > 1 else None,
            "title": made[f"title_{lang}"], "day": day(made, lang)}


def day(made, lang):
    """`published_day` when the document has one (a day alone); else the day of `published`, else of `first_seen`, in
    Korean time on the ko card and in UTC on the en card."""
    if made.get("published_day"):
        return made["published_day"]
    if not (made.get("published") or made.get("first_seen")):
        return None  # no day: no day line
    at = datetime.datetime.strptime(published_at(made), SITE_TIME)
    return at.replace(tzinfo=datetime.timezone.utc).astimezone(KST if lang == "ko" else datetime.timezone.utc) \
        .date().isoformat()


@functools.lru_cache(maxsize=None)
def font(weight, size):
    """Pretendard of a weight at a size in CSS pixels, drawn at `SCALE`."""
    return ImageFont.truetype(str(HERE / "fonts" / f"Pretendard-{WEIGHTS[weight]}.otf"), round(size * SCALE),
                              layout_engine=ImageFont.Layout.BASIC)


@functools.lru_cache(maxsize=None)
def foot():
    return Image.open(HERE / "foot.png").convert("RGB")


# The CVE id's letter-spacing (`.cve`: -0.01em of its 60 px), drawn glyph by glyph on the font's own advances.
CVE_SPACING = -0.01 * 60


def length(text, weight, size, spacing=0):
    """A text's width in CSS pixels; `spacing` after each character, as CSS letter-spacing adds it."""
    return font(weight, size).getlength(text) / SCALE + spacing * len(text)


def baseline(top, size, line=None):
    """The baseline of a line box at `top` of a text of `size` whose line height is `line` (None: `normal`)."""
    content = (ASCENT + DESCENT) * size
    return top + ((line if line is not None else content) - content) / 2 + ASCENT * size


# The title's sizes and most lines, the first that holds wins; the last one leaves the day out. The design's, not
# settings.
TITLE_FITS = ((40, 3, True), (36, 3, True), (32, 3, True), (32, 4, False))


def title_fit(text):
    """(size, lines, whether the day is shown) of the title: the first of `TITLE_FITS` its lines fit; none, no title
    (None, [], True): the messenger prints the page's own title under the picture."""
    for size, most, with_day in TITLE_FITS:
        if len(lines := title_lines(text, size=size)) <= most:
            return size, lines, with_day
    return None, [], True


def title_lines(text, width=TEXT_W, weight=700, size=40):
    """The title's lines (`.title`: keep-all, overflow-wrap anywhere): broken between words only, Korean too; a word
    longer than the line broken inside it. Never cut."""
    fits = lambda line: length(line, weight, size) <= width  # noqa: E731
    lines, line = [], ""
    for word in text.split():
        while word:
            joined = f"{line} {word}" if line else word
            if fits(joined):
                line, word = joined, ""
            elif line:
                lines.append(line)
                line = ""
            else:  # alone and too long: the most of it that fits, at least one character
                most_n = next(n for n in range(len(word), 0, -1) if n == 1 or fits(word[:n]))
                lines.append(word[:most_n])
                word = word[most_n:]
    return lines + ([line] if line else [])


def draw(given):
    """The card's PNG of the values `inputs` gives. Nothing is cut: the title at the size and in the lines it fits
    (`title_fit`), the day left out where it says so."""
    picture = Image.new("RGB", (WIDTH * SCALE, FOOT * SCALE), BG)
    pen = ImageDraw.Draw(picture)
    px = lambda value: round(value * SCALE)  # noqa: E731

    def text(x, base, words, weight, size, fill, spacing=0):
        if not spacing:
            pen.text((px(x), px(base)), words, font=font(weight, size), fill=fill, anchor="ls")
            return
        for glyph in words:  # one at a time, each moved by the spacing (BASIC layout: no kerning to lose)
            pen.text((x * SCALE, px(base)), glyph, font=font(weight, size), fill=fill, anchor="ls")
            x += length(glyph, weight, size, spacing)

    # The gauge: the track and the arc of the score, or the dashed circle; the score or "—" in its middle.
    cvss = given["cvss"]
    box = lambda r: [px(GAUGE_X - r), px(MIDDLE - r), px(GAUGE_X + r), px(MIDDLE + r)]  # noqa: E731
    if cvss is None:
        for n in range(DASHES):
            start = -90 + n * 360 / DASHES
            pen.arc(box(DASH_R + DASH_W / 2), start, start + 180 / DASHES, fill=RULE_2, width=px(DASH_W))
    else:
        pen.arc(box(RING_R + RING_W / 2), 0, 360, fill=RULE_2, width=px(RING_W))
        share = min(cvss, 10) / 10
        if share > 0:
            colour = next(colour for cut, colour in ARCS if cvss >= cut)
            end = -90 + 360 * share
            pen.arc(box(RING_R + RING_W / 2), -90, end, fill=colour, width=px(RING_W))
            for angle in (-90, end):  # the round caps: a disc at each end
                x = GAUGE_X + RING_R * math.cos(math.radians(angle))
                y = MIDDLE + RING_R * math.sin(math.radians(angle))
                pen.ellipse([px(x - RING_W / 2), px(y - RING_W / 2), px(x + RING_W / 2), px(y + RING_W / 2)],
                            fill=colour)
    number, weight, ink = (f"{cvss:.1f}", 700, INK) if cvss is not None else ("—", 600, INK_3)
    text(GAUGE_X - length(number, weight, 83) / 2, baseline(MIDDLE - (ASCENT + DESCENT) * 83 / 2, 83), number,
         weight, 83, ink)

    # The text column, centred as the mock centres it with the lines it has: the sign (56), the CVE line (20 above
    # it), the title (16 above it, 1.3 of its size a line), the day (18 above it).
    cve_w = length(given["cve"], 700, 60, CVE_SPACING) if given["cve"] else 0
    more_w = length(given["more"], 500, 40) if given["more"] else 0
    wrapped = bool(given["more"]) and cve_w + 18 + more_w > TEXT_W  # "외 N건" under the id when the line is full
    size, lines, with_day = title_fit(given["title"])
    shown_day = given["day"] if with_day else None
    height = (56 + (20 + 69 + (4 + (ASCENT + DESCENT) * 40 if wrapped else 0) if given["cve"] else 0)
              + (16 + 1.3 * size * len(lines) if lines else 0) + (18 + (ASCENT + DESCENT) * 30 if shown_day else 0))
    top = MIDDLE - height / 2

    back, ink = BADGES[given["level"]]
    word_w = length(given["word"], 700, 34)
    badge = [px(TEXT_X), px(top), px(TEXT_X + 19 * 2 + word_w), px(top + 56)]
    pen.rounded_rectangle(badge, radius=px(9), fill=back)
    if given["dashed"]:  # a 3.5 px dashed border over the badge's own colour: dashes 7, gaps 3 along its sides
        edge, corner = px(3.5), px(9)
        pen.rounded_rectangle(badge, radius=corner, outline=DASHED_BADGE, width=edge)
        left, upper, right, lower = badge
        for start, end, across in ((left + corner, right - corner, False), (upper + corner, lower - corner, True)):
            run, period = end - start, px(10)
            phase = start + (run % period) // 2 + px(7)  # centred on the side
            for gap in range(phase, end - px(3) + 1, period):
                for side in ((left, left + edge - 1) if across else (upper, upper + edge - 1),
                             (right - edge + 1, right) if across else (lower - edge + 1, lower)):
                    pen.rectangle([side[0], gap, side[1], gap + px(3) - 1] if across
                                  else [gap, side[0], gap + px(3) - 1, side[1]], fill=back)
    sign_base = baseline(top + (56 - 1.2 * 34) / 2, 34, 1.2 * 34)
    text(TEXT_X + 19, sign_base, given["word"], 700, 34, ink)
    if given["why"]:
        text(TEXT_X + 19 * 2 + word_w + 24, sign_base, given["why"], 800 if given["kev"] else 700, 34,
             KEV if given["kev"] else INK_2)
    y = top + 56
    if given["cve"]:
        y += 20
        cve_base = baseline(y, 60, 69)
        text(TEXT_X, cve_base, given["cve"], 700, 60, INK, CVE_SPACING)
        if given["more"] and not wrapped:
            text(TEXT_X + cve_w + 18, cve_base, given["more"], 500, 40, INK_2)
        y += 69
        if wrapped:
            text(TEXT_X, baseline(y + 4, 40), given["more"], 500, 40, INK_2)
            y += 4 + (ASCENT + DESCENT) * 40
    y += 16 if lines else 0
    for line in lines:
        text(TEXT_X, baseline(y, size, 1.3 * size), line, 700, size, INK)
        y += 1.3 * size
    if shown_day:  # the mock's 400: the nearest weight here, 500
        text(TEXT_X, baseline(y + 18, 30), shown_day, 500, 30, INK_2)

    card = Image.new("RGB", (WIDTH, HEIGHT), BG)
    card.paste(picture.reduce(SCALE), (0, 0))
    card.paste(foot(), (0, FOOT))
    out = io.BytesIO()
    # 256 colours: a card of 56 KB becomes 22 KB, and the eye sees no change.
    card.quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(out, "PNG", optimize=True)
    return out.getvalue()
