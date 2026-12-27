"""Readers: a stored answer in, its items out, each as an extract of only what the Processor uses.

Machine work and nothing else: no reader asks what a text means. A body that is not of the reader's form raises
`Unreadable`."""

import csv
import gzip
import html
import json
import math
import re
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

# Where the CVE list keeps a CVE's record: moved, the Summarizer reads it too.
from pipeline.records import RECORDS
# Where the public reads about a CVE, and a story's own page at Hacker News: one copy, in `pipeline.mentions`;
# `CVE_PAGE` imported back, read here by `linking` and the tests.
from pipeline.mentions import CVE_PAGE, HN_ITEM
from pipeline.trail import SAID_CHARS

CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
SCORES = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")  # the keys a record gives a CVSS score under
ATOM = "{http://www.w3.org/2005/Atom}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}encoded"  # an RSS entry's whole text
# Where SonicWall's site keeps an advisory's page: its list gives no address (other stored bodies link this form).
ADVISORY = "https://psirt.global.sonicwall.com/vuln-detail/"


class Unreadable(ValueError):
    pass


class Extract(NamedTuple):
    id: str  # the item's own, as its Source names it
    date: float | None  # the item's own
    title: str
    link: str
    text: str
    cves: tuple  # the CVE ids it names, in the order it names them
    links: tuple = ()  # the addresses its entry links to (an HTML summary's links, which its text loses)


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def plain(html):
    """The words of a piece of HTML, on one line."""
    parser = Text()
    parser.feed(html)
    parser.close()
    return " ".join(" ".join(parser.parts).split())


def cves(*texts):
    return tuple(dict.fromkeys(found.upper() for text in texts for found in CVE.findall(text)))


SURROGATE = re.compile(rb"\\u[dD][89a-fA-F][0-9a-fA-F]{2}")
ZONES = {"KST": "+0900", "JST": "+0900"}  # names the mail form does not know, written by Sources we read


def when(text):
    """Seconds, from a time as the CVE list writes it (one with no zone is UTC); None when it is no time."""
    try:
        time = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).timestamp()


def record_address(cve):
    """The address of a CVE's record in the CVE list."""
    _, year, number = cve.split("-")
    return f"{RECORDS}{year}/{number[:-3]}xxx/{cve}.json"


def loaded(body):
    try:
        made = json.loads(body)
    except ValueError as error:
        raise Unreadable(f"not JSON: {error}") from None
    if SURROGATE.search(body if isinstance(body, bytes) else body.encode("utf-8", "surrogatepass")):
        # A lone half of a UTF-16 pair (valid JSON, no text): put back as U+FFFD, so that nothing after it fails on it.
        made = json.loads(json.dumps(made, ensure_ascii=False).encode("utf-8", "surrogatepass")
                          .decode("utf-8", "replace"))
    return made


def listed_in(body, key, form):
    """The list a JSON answer holds under `key`, its rows. An answer that is not an object with a list there (or no
    JSON a reader can be given) cannot be read: `form` says whose form it is not."""
    try:
        rows = loaded(body)[key]
        if not isinstance(rows, list):
            raise TypeError(key)
    except (KeyError, TypeError, AttributeError):
        raise Unreadable(form) from None
    return rows


class Day(float):
    """A date written as a day alone: as a number, midnight UTC of the written day. The time within the day is not said,
    and none is put in its place: the item is dated at the day and kept as a day alone (`mention.day`), which the site
    draws with no time."""


class Midnight(float):
    """An entry's date written as a whole time of exactly 00:00:00 in its own zone. A machine cannot tell a day with
    no time written so from a real midnight, so nothing is guessed: it is the float it was, and only for a Source
    whose entry says its feed writes a day with no time (`date_only`) is it read as a day alone (`linking.entry`):
    `day`, the written day as a `Day` is one (midnight UTC of the day its own zone's calendar says)."""

    def __new__(cls, seconds, day):
        made = super().__new__(cls, seconds)
        made.day = day
        return made


class NoLater(float):
    """Not a date: the latest moment an entry can be of, where its list states a month and no day (Atlassian's: a
    year's heading, a month's name). It bounds the entry's age and dates nothing: an entry whose month ended more than
    keep_days ago is old by its list's own word, and any other is dated by what states its day (its page), or by
    nothing (`Linking.entry`)."""


DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def dated(text):
    """Seconds, from an entry's date as feeds write it: the mail form, ISO, or a day alone (one with no zone is UTC;
    a day alone is a `Day`, a whole time of exactly 00:00:00 in its own zone a `Midnight`). None when the entry has
    none."""
    text = (text or "").strip()
    if not text:
        return None
    words = text.rsplit(" ", 1)
    if len(words) == 2 and words[1].upper() in ZONES:
        text = f"{words[0]} {ZONES[words[1].upper()]}"
    try:
        time = parsedate_to_datetime(text)
    except ValueError:
        if when(text) is None:
            raise Unreadable(f"an entry's date is no date: {text!r}") from None
        if DAY.fullmatch(text):
            return Day(when(text))
        time = datetime.fromisoformat(text.replace("Z", "+00:00"))
    seconds = (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).timestamp()
    if (time.hour, time.minute, time.second, time.microsecond) != (0, 0, 0, 0):
        return seconds
    return Midnight(seconds, datetime(time.year, time.month, time.day, tzinfo=timezone.utc).timestamp())


HREF = re.compile(r"""href\s*=\s*["']?(https?://[^"'\s>]+)""", re.IGNORECASE)


def entry(id, date, title, link, summary, content=""):
    """One entry of a feed as its extract. Its text is its summary; what its whole content names is read too (also
    in the addresses it links), the content itself is not kept with the entry: the entry's page is asked for."""
    title, link = " ".join((title or "").split()), (link or "").strip()
    if not link:  # its address is what an Incident with no CVE is held under
        raise Unreadable(f"an entry has no link: {title!r}")
    return Extract((id or "").strip() or link, dated(date), title, link, plain(summary or ""),
                   cves(title, link, summary or "", content or ""),
                   tuple(dict.fromkeys(form for link in HREF.findall((summary or "") + (content or ""))
                                       for form in (link, html.unescape(link)))))  # "&amp;" is "&"; "&not" stays


def feed(body):
    """The entries of a feed, whatever its form: RSS or Atom. What a Source's entry names no reader for is read by
    this one; another form has its own reader, named by the entry (`NAMED`)."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as error:
        raise Unreadable(f"not XML: {error}") from None
    if root.tag == "rss":
        return each([lambda item=item: entry(item.findtext("guid"), item.findtext("pubDate"), item.findtext("title"),
                                             item.findtext("link"), item.findtext("description"), item.findtext(CONTENT))
                     for item in root.iter("item")])
    if root.tag == ATOM + "feed":
        return each([lambda item=item: entry(
            item.findtext(ATOM + "id"), item.findtext(ATOM + "published") or item.findtext(ATOM + "updated"),
            item.findtext(ATOM + "title"),
            next((link.get("href") for link in item.iter(ATOM + "link") if link.get("rel", "alternate") == "alternate"), ""),
            item.findtext(ATOM + "summary"), item.findtext(ATOM + "content")) for item in root.iter(ATOM + "entry")])
    raise Unreadable(f"not a feed: <{root.tag}>")


class Entries(list):
    """A feed's entries that could be read; `skipped`, why each of the others could not."""
    skipped = ()


def each(makers):
    """Reads every entry by itself: one with no link or no date that can be read is passed over and said, and the
    others are read. None that can be read, and one could not: the feed itself cannot be read."""
    read, skipped = Entries(), []
    for make in makers:
        try:
            read.append(make())
        except Unreadable as error:
            skipped.append(str(error))
    if skipped and not read:
        raise Unreadable(skipped[0])
    read.skipped = skipped
    return read


def passed(why):
    """What a whole file's reader tells the log of the rows it passed: how many, and why the first."""
    return {"passed": len(why), "passed_why": why[0][:SAID_CHARS]} if why else {}


class Passed(list):
    """The rows of a whole file that could be read (the catalog's, the delta log's, Ubuntu's notices); `said`, the rows
    passed (`passed`). Unlike a feed's entries passed over (`Entries.skipped`, the log's alone), such an answer counts
    toward the alert of answers that cannot be read: what a passed row holds is lost while it stays odd."""
    said = {}


def passing(makers):
    """Every row read by itself, as `each` reads a feed's entries; the rows passed are said."""
    read = each(makers)
    made = Passed(read)
    made.said = passed(read.skipped)
    return made


CELLS = re.compile(r"(?<!\\)\|")  # a table row's cells; a bar inside a cell is written with a backslash
RULE = re.compile(r":?-+:?")  # a cell of the line under a table's heading
LINKED = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)\)")
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
# The ways of writing a day met on the vendors' list pages: 2026-11-20 (D-Link's with " GMT" after it: the day as it
# is kept, UTC), 18 Nov 2026, Nov 20, 2026 (with no comma in the title of Atlassian's monthly bulletin: "September 15
# 2026"), and 11/20/2026 with the month first (a recorded "10/13/2026" of Zoom's list says which).
DAYS = (re.compile(r"(?P<y>\d{4})-(?P<m>\d{1,2})-(?P<d>\d{1,2})(?: GMT)?"),
        re.compile(r"(?P<d>\d{1,2}) (?P<name>[A-Za-z]{3,9})\.? (?P<y>\d{4})"),
        re.compile(r"(?P<name>[A-Za-z]{3,9})\.? (?P<d>\d{1,2}),? (?P<y>\d{4})"),
        re.compile(r"(?P<m>\d{1,2})/(?P<d>\d{1,2})/(?P<y>\d{4})"))


def day(text):
    """A day as a list page writes it, as a `Day`; None when the cell holds anything else."""
    for form in DAYS:
        found = form.fullmatch(" ".join(text.split()))
        if found:
            said = found.groupdict()
            name = (said.get("name") or "")[:3].lower()
            try:
                month = int(said["m"]) if said.get("m") else MONTHS.index(name) + 1
                return Day(datetime(int(said["y"]), month, int(said["d"]), tzinfo=timezone.utc).timestamp())
            except ValueError:  # no such month, or no such day in it
                return None
    return None


def stated(text):
    """Seconds, from the time a page states it was published: as a feed writes a date (`dated`), or a day as a list
    page writes one (`day`: Zyxel's "2026-8-4"), which is a day alone. None when it is neither."""
    try:
        return dated(text)
    except Unreadable:
        return day(text)


def listed(text, columns):
    """The entries of a list page, from the Markdown copy the Fetcher keeps of it: every row of its tables, the
    title, the address (a link's) and the day each taken from the column the Source's entry names (`columns`, from
    1); where the title's column is the address's, the title is the link's words, not the cell's other words (D-Link's
    publication id and products after its link). A row with no address is passed over and said, as a feed's entry with
    no link is. A day that cannot be read is no day: the entry is kept without one and counted (`undated`). A page with
    no such row cannot be read."""
    title_at, address_at, day_at = (columns[name] - 1 for name in ("title", "address", "day"))
    rows = [[cell.strip() for cell in CELLS.split(line.strip().removeprefix("|").removesuffix("|"))]
            for line in text.split("\n") if line.lstrip().startswith("|")]
    ruled = [all(RULE.fullmatch(cell) for cell in row) for row in rows]
    rows = [row for at, row in enumerate(rows) if not ruled[at] and not any(ruled[at + 1:at + 2])  # no heading
            and len(row) > max(title_at, address_at, day_at)]
    if not rows:
        raise Unreadable("a list page with no row of a table that has the columns its entry names")
    words = lambda cell: " ".join(LINKED.sub(r"\1", cell).split())  # noqa: E731
    undated = []

    def make(row):
        when, link = day(row[day_at]), LINKED.search(row[address_at])
        if not link:
            raise Unreadable(f"an entry has no link: {words(row[title_at])!r}")
        undated.append(when is None)  # a row passed over is no entry
        rest = " | ".join(words(cell) for at, cell in enumerate(row) if at not in (title_at, day_at) and words(cell))
        title = words(link.group(1) if title_at == address_at else row[title_at])
        return Extract(link.group(2), when, title, link.group(2), rest, cves(*row))
    read = each([lambda row=row: make(row) for row in rows])
    read.undated = sum(undated)
    return read


HEADING = re.compile(r"#{1,6} (.*)")  # a heading of the Markdown copy, of any level: its words
ITEM = re.compile(r"\s*[*+-] (.*)")  # the first line of an item of a list


def headings(text):
    """The entries of a list page whose day is a heading above them (Mozilla's: "## November 24, 2026", then a list of
    links), from the Markdown copy the Fetcher keeps of it: every item of its lists is an entry, its title the link's
    words, its address the link, its day the heading above it. A heading that is no day dates nothing under it: such an
    entry is kept with no day and counted (`undated`), as `listed` keeps a row whose day cannot be read. An item with no
    link is passed over and said. A page with no item of a list cannot be read."""
    above, items, undated = None, [], []
    for line in text.split("\n"):
        heading, item = HEADING.fullmatch(line), ITEM.fullmatch(line)
        if heading:
            above = day(heading[1])
        elif item:
            items.append((item[1], above))
    if not items:
        raise Unreadable("a list page with no item of a list")

    def make(line, when):
        link = LINKED.search(line)
        if not link:
            raise Unreadable(f"an entry has no link: {' '.join(line.split())!r}")
        undated.append(when is None)
        return Extract(link.group(2), when, " ".join(link.group(1).split()), link.group(2),
                       " ".join(LINKED.sub("", line).split()), cves(line))
    read = each([lambda line=line, when=when: make(line, when) for line, when in items])
    read.undated = sum(undated)
    return read


YEAR = re.compile(r"\d{4}")
# A month's name alone, as an item of a list ("December", "SEPTEMBER", "Dec"): its whole name or its first three
# letters, nothing that only begins like one ("Marking").
MONTH_NAMES = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
               "november", "december")
LAST_ZONE = 12 * 3600  # how long after its end in UTC a month's last day ends in the last zone on earth


def months(text):
    """The entries of a list page that gives no day (Atlassian's: a year's heading "### 2026", a month's name as an
    item of a list, "* December", and that month's links on the lines below it), from the Markdown copy the Fetcher
    keeps of it: every link under a heading that is a year is an entry, also where several stand on one line, its
    title the link's words, its address the link, and the CVEs its own words and address name. A month is no day: each
    has none and is counted (`undated`). What the list does state bounds its age: where its date would stand is the
    end of its month (`NoLater`: the first moment of the next month, where the month ends last on earth), which dates
    nothing; one under a year and no month's name is bounded by the end of its year, so that a list whose months
    stopped being read does not leave every entry of every year waiting for its page. A heading that is no year ends
    the list. A page with no link under a year cannot be read."""
    read, year, bound = Entries(), None, None
    for line in text.split("\n"):
        heading, item = HEADING.fullmatch(line), ITEM.fullmatch(line)
        name = item[1].strip().lower() if item else ""
        if heading:
            year = int(heading[1]) if YEAR.fullmatch(heading[1].strip()) else None
            bound = year and NoLater(datetime(year + 1, 1, 1, tzinfo=timezone.utc).timestamp() + LAST_ZONE)
        elif year and (name in MONTH_NAMES or name in MONTHS):
            month = MONTHS.index(name[:3])  # from 0: the month after it is `month + 1` of 12
            after = datetime(year + (month + 1) // 12, (month + 1) % 12 + 1, 1, tzinfo=timezone.utc)
            bound = NoLater(after.timestamp() + LAST_ZONE)
        elif year:
            read += [Extract(link, bound, " ".join(words.split()), link, " ".join(LINKED.sub("", line).split()),
                             cves(words, link)) for words, link in LINKED.findall(line)]
    if not read:
        raise Unreadable("a list page with no link under a year's heading")
    read.undated = len(read)
    return read


POST = re.compile(r"https?://[^)\s]+/post-\d+")  # a post's own address on a forum thread's page (Proxmox's forum)


# In the page as received: a post's own link, and the tag after it that holds when it was posted. An attribute is
# met where its name begins (`data-href`, `data-datetime` are others).
POSTED = re.compile(r"""<a\s[^>]*(?<![\w-])href=["'][^"']*/(post-\d+)["'][^>]*>\s*"""
                    r"""<time\s[^>]*(?<![\w-])datetime=["']([^"']+)["']""")
NUMBER = re.compile(r"#\d[\d,.]*")  # the words of a post's second item: its number in its thread ("#113")
AUTHOR = re.compile(r"#{1,6} \[[^\]]*\]\([^)\s]*/members/[^)\s]*\)")  # an author's name over a post: one link
# A line that is one link to a member, its words a picture or plain: an author's avatar, written before the name.
MEMBER = re.compile(r"\[(?:!\[[^\]]*\]\([^)]*\)|[^\[\]]*)\]\([^)\s]*/members/[^)\s]*\)")
EDITED = re.compile(r"Last edited(?: by a moderator)?: .+")  # the forum's line under a post that was edited
FOOT = "Share:"  # the first line of a thread page's foot, after its last post


def posts(text, body=None):
    """The entries of a forum thread's page whose posts are the entries (Proxmox's advisories), from the Markdown copy
    the Fetcher keeps of it and the page as received (`body`): every post is an entry, met where an item of a list is
    one link to a post's own address (`.../post-676278`) and the item after it links there too with the post's
    number for its words ("#2"). A link to a post in a post's own words, an item of a list, is no post.
    Its time is the one the page as received states for it, the `datetime` of the tag after the post's own link, to
    the second and with its zone. The link's words are not read for it: a post under a week old has "Today at 01:43"
    there (a list page of the forum asked on 12-06), and a post dated by a day's words where its tag is missing would
    change its date when the tag is found again. A post with no such tag, one whose tag states a day and no time, and
    one the page dates twice with two times has no date and is counted (`undated`). The page as received also tells
    which posts are there: a post it dates that the copy begins nowhere (its two items written another way) would be
    read as lines of the post before it, so such a page cannot be read; nor one that begins a post twice.
    Its lines are those after its two items: the copy writes each post's author (an avatar's link, a heading that is
    one link to the member, the member's counts) before the post's first item, so a post's lines end at the last
    author's heading before the next post (the avatar before the heading taken off), and the last post's at the last
    "Share:", the page's foot (the thread's "Status" before it taken off). A post whose end is not found makes the
    page unreadable: lines run on would hold the foot's mark of when the page was made, and every read would change
    the post. The forum's line under an edited post ("Last edited: ...", "Last edited by a moderator: ...") is not
    the post's: it is written in words
    for a week, and would change the post at reads with no edit. Its title is the words of its first line (a
    heading's marks taken off), its text the lines after it; one with no line cannot be read. Its CVEs are those its
    title and its text name. A page with no post cannot be read."""
    lines = text.split("\n")

    def numbered(at, address):
        after = next((line for line in lines[at + 1:] if line.strip()), "")
        found = item_link(after)
        return found and found[2] == address and NUMBER.fullmatch(found[1].strip())

    starts = [(at, link[2]) for at, link in enumerate(map(item_link, lines))
              if link and POST.fullmatch(link[2]) and numbered(at, link[2])]
    if not starts:
        raise Unreadable("a thread's page with no post")
    # shortcut: read as UTF-8 whatever charset the answer states, as `as_received`; the tags are ASCII.
    posted = {}
    for post, time in POSTED.findall(bytes(body).decode("utf-8", "replace") if body is not None else ""):
        posted[post] = time if posted.setdefault(post, time) == time else ""  # two times of one post: neither
    # The page as received is the witness of which posts the copy holds: a post it dates that the copy begins
    # nowhere would be read as lines of the post before it, and one begun twice would be cut in two.
    begun = [address.rsplit("/", 1)[1] for _, address in starts]
    odd = sorted(set(posted) - set(begun)) + [post for post in begun if begun.count(post) > 1]
    if odd:
        raise Unreadable(f"a post the page dates is begun nowhere in its copy, or one is begun twice: {odd[0]}")
    read = Entries()
    for (at, address), (end, _) in zip(starts, starts[1:] + [(len(lines), None)]):
        own, last = [line.rstrip() for line in lines[at + 1:end]], end == len(lines)
        own = own[next(n for n, line in enumerate(own) if line) + 1:]  # after its number's item
        ends = [n for n, line in enumerate(own) if (line.strip() == FOOT if last else AUTHOR.fullmatch(line.strip()))]
        if not ends:
            raise Unreadable(f"a post with no end: {address}")
        own = "\n".join(own[:ends[-1]]).strip().split("\n")
        if last and len(own) > 1 and own[-2] == "Status" and own[-1].startswith(":"):  # the thread's, before the foot
            del own[-2:]
        elif not last and MEMBER.fullmatch(own[-1]):  # the next author's avatar
            own.pop()
        own = "\n".join(own).strip().split("\n")
        if EDITED.fullmatch(own[-1]):
            own.pop()
        first, _, own = "\n".join(own).strip().partition("\n")
        own = own.strip()
        if not first:
            raise Unreadable(f"a post with no line: {address}")
        heading = HEADING.fullmatch(first)
        title = " ".join(LINKED.sub(r"\1", heading[1] if heading else first).split())
        stated = posted.get(address.rsplit("/", 1)[1], "")
        read.append(Extract(address, when(stated) if "T" in stated else None, title, address, own, cves(title, own)))
    read.undated = sum(one.date is None for one in read)
    return read


def item_link(line):
    """The link of an item of a list that is one link and nothing else, as its match; None for any other line."""
    item = ITEM.fullmatch(line)
    return LINKED.fullmatch(item[1].strip()) if item else None


def sonicwall(body):
    """SonicWall's list of advisories."""
    made = loaded(body)
    if not isinstance(made, list):
        raise Unreadable("not the form of SonicWall's list")
    return each([item(lambda one=one: entry(one["advisory_id"], one.get("published_when"), one.get("title"),
                                            ADVISORY + one["advisory_id"], status(one) + (one.get("summary") or ""),
                                            str(one.get("cve") or "")),
                      "SonicWall's") for one in made])


def status(one):
    """A SonicWall advisory's `vuln_status` ("Not Applicable", "Under Investigation") as its text's lead: without it a
    notice that the product is not affected reads as one that it is."""
    given = one.get("vuln_status")
    return f"{' '.join(given.split())}: " if isinstance(given, str) and given.strip() else ""


def finite(value):
    """A number as a Source gives it, or None: no text, no truth value, no NaN or infinity."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return value


def item(make, whose):
    """One item of a list, read by itself: one whose fields are not of their form is said, and the others read."""
    def read():
        try:
            return make()
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise Unreadable(f"an item of {whose} answer is not of its form: {error!r}") from None
    return read


def story(hit):
    when_made, id = finite(hit["created_at_i"]), hit["objectID"]
    if when_made is None or not isinstance(id, str) or not all(isinstance(hit.get(key) or "", str)
                                                                for key in ("title", "url", "story_text")):
        raise ValueError("a story's time, id or texts")
    points = hit.get("points")
    return (Extract(id, float(when_made), " ".join((hit.get("title") or "").split()),
                    (hit.get("url") or "").strip() or HN_ITEM + id, plain(hit.get("story_text") or ""),
                    cves(hit.get("title") or "", hit.get("url") or "", hit.get("story_text") or "")),
            points if isinstance(points, int) and not isinstance(points, bool) else None)


def stories(body):
    """HN's answer of stories: [(a story as its extract, its points)]. A story's address is what it links: that is
    what it is about, and the page that is read. One that links nothing has its own page at HN."""
    hits = listed_in(body, "hits", "not the form of HN's answer")
    return each([item(lambda hit=hit: story(hit), "HN's") for hit in hits])


def facts(body, only=None):
    """An answer of a Source that only adds facts to what is held, told by its form.

    ("points", [(a story's id, its points)]): HN's stories by their points.
    ("rows", {a CVE: what the distribution says of it, a row for each package and release}): Debian's tracker (a map
    of packages), Alpine's secdb (a list of packages with the versions that fix) and Arch's issue list (a list of
    groups, each naming its packages and its CVEs: a row for each package, the group's other CVEs left out). A row is
    as the distribution gives it; of Debian's, the version each repository carries now is left out: it moves with
    every upload and says nothing of the CVE. `only`: the CVEs whose rows are read (those that are held); None reads
    every CVE's.

    A row not of its form (Arch's group, Alpine's package, Debian's entry of a held CVE) is passed and said, and the
    others are read. The CVEs it names are `passed`, all their rows with them: what is kept of them is neither changed
    nor taken away for it (`Processor.told`). One that names no CVE cannot tell what it held, and passed it could take
    a held CVE's rows away: the answer cannot be read, as before. Nor can one with no row that can be read, or an
    object with no package at all (Debian's `{}`): never "no CVE has a row", which takes away every row kept."""
    made = loaded(body)
    rows, odd, why, read = Rows(), set(), [], 0

    def take(row, make):
        """One row by itself: what `make` reads of it joins the rows, or it is passed."""
        nonlocal read
        try:
            got = make()
        except (KeyError, TypeError, AttributeError) as error:
            named = cves(json.dumps(row))
            if not named:
                raise Unreadable(f"a row that names no CVE is not the form of a Source of facts: {error!r}") from None
            odd.update(cve for cve in named if only is None or cve in only)
            why.append(f"a row is not the form of a Source of facts: {error!r}")
            return
        read += 1
        for cve, said in got.items():
            rows.setdefault(cve, []).extend(said)

    def group(one):
        said = {key: value for key, value in one.items() if key not in ("packages", "issues")}
        return {cve: [{"package": package} | said for package in one["packages"]]
                for cve in cves(*one["issues"]) if only is None or cve in only}
    try:
        if isinstance(made, list):  # Arch's: the only one that is a list at its top
            for one in made:
                take(one, lambda one=one: group(one))
        elif isinstance(made.get("hits"), list):  # a story whose points are not a whole number has none here
            points = [(hit["objectID"], hit["points"]) for hit in made["hits"] if isinstance(hit, dict)
                      and isinstance(hit.get("objectID"), str)
                      and isinstance(hit.get("points"), int) and not isinstance(hit.get("points"), bool)]
            if made["hits"] and not points:
                raise KeyError("points")  # none of its stories has points: not this answer's form
            return "points", points
        elif isinstance(made.get("packages"), list):
            release, repository = made["distroversion"], made["reponame"]

            def fixes(entry):
                got = {}
                for version, ids in entry["pkg"]["secfixes"].items():
                    for cve in cves(*(ids or [])):  # an id may stand beside another kind of id, or be none of a CVE
                        if only is None or cve in only:
                            got.setdefault(cve, []).append({"package": entry["pkg"]["name"], "release": release,
                                                            "repository": repository, "version": version})
                return got
            for entry in made["packages"]:
                take(entry, lambda entry=entry: fixes(entry))
        elif not made:
            raise Unreadable("an object with no package is not the form of a Source of facts")
        else:
            for package, entries in made.items():
                for id, entry in entries.items():
                    if not CVE.fullmatch(id):
                        continue
                    if only is not None and id.upper() not in only:
                        read += 1  # not opened: it is of a CVE nobody holds
                        continue
                    take({id: entry}, lambda package=package, id=id, entry=entry: {id.upper(): [
                        {"package": package, "release": release}
                        | {key: value for key, value in said.items() if key != "repositories"}
                        for release, said in entry["releases"].items()]})
    except (KeyError, TypeError, AttributeError):
        raise Unreadable("not the form of a Source of facts") from None
    if why and not read:
        raise Unreadable(why[0])
    for cve in odd:  # read again only whole: none of its rows is changed now
        rows.pop(cve, None)
    rows.passed, rows.said = frozenset(odd), passed(why)
    return "rows", rows


class Rows(dict):
    """A facts reader's rows, {a CVE: its rows}; `said`, what it tells the log of the file itself, which goes into no
    CVE's facts; `stated`, what the file states of itself, kept once for the Source (None: a reader that keeps none);
    `passed`, the CVEs whose rows it passed (`facts`), whose kept rows stay as they are."""
    said, stated = {}, None
    passed = frozenset()


EPSS_HEADING = "cve,epss,percentile"
# Of the file's first line, a comment: for the log, and kept once for the Source.
EPSS_SAYS = ("model_version", "score_date")


def epss(body, only=None):
    """FIRST's EPSS file, a gzip CSV: per CVE its score and its percentile as the file writes them (text, nothing
    rounded). Its first line gives the model's version and the scores' day: for the log and kept once for the Source
    (`stated`), never in a CVE's facts, where they would change every row each day. No heading line, a first line
    that states no model version or no day (each stripped), or no row: it cannot be read, never "no CVE has a value",
    which would take away every value kept. `only`: the CVEs whose rows are read; None reads every CVE's."""
    try:
        lines = gzip.decompress(body).decode("utf-8").splitlines()
    except (OSError, EOFError, zlib.error, UnicodeDecodeError) as error:
        raise Unreadable(f"not a gzip CSV: {error}") from None
    comment = lines.pop(0) if lines and lines[0].startswith("#") else "#"
    if not lines or lines[0] != EPSS_HEADING:
        raise Unreadable(f"no heading line {EPSS_HEADING}")
    stated = {key.strip(): value.strip() for key, _, value in (part.partition(":") for part in comment[1:].split(","))}
    if lacks := [key for key in EPSS_SAYS if not stated.get(key)]:  # values with no day are not taken
        raise Unreadable(f"its first line states no {' and no '.join(lacks)}")
    rows, scored = Rows(), 0
    for row in csv.reader(lines[1:]):
        if len(row) == 3 and CVE.fullmatch(row[0]):  # another line is no row
            scored += 1
            if only is None or row[0].upper() in only:
                rows[row[0].upper()] = [{"epss": row[1], "percentile": row[2]}]
    if not scored:
        raise Unreadable("no row of a CVE under the heading")
    rows.said = rows.stated = {key: stated[key] for key in EPSS_SAYS}
    return "rows", rows


def epss_scores(body, only=None):
    """Of an EPSS file `epss` has read, each CVE's score: {a CVE: (the score as a number, as written)}, for the day's
    comparison (`Processor.risen`). Lean, as a whole file is 400,000 rows: one pair per distinct score. A score that is
    no number from 0 to 1 is no score. `only` as of `epss`."""
    scores, made = {}, {}
    for row in csv.reader(gzip.decompress(body).decode("utf-8").splitlines()):
        if len(row) != 3 or not CVE.fullmatch(row[0]) or only is not None and row[0].upper() not in only:
            continue  # the first line and the heading are no row
        if (score := made.get(row[1])) is None:
            try:
                score = made[row[1]] = (float(row[1]), row[1]) if 0 <= float(row[1]) <= 1 else False
            except ValueError:
                score = made[row[1]] = False
        if score:
            scores[row[0].upper()] = score
    return scores


def nuclei(body, only=None):
    """The Nuclei templates' index, JSON Lines: per CVE the `file_path` of each of its templates, as written (a list:
    that a CVE has one line is not shown). A line that is no object with a text `ID` and `file_path` is passed and
    counted (`skipped`); none that can be read: the index cannot be. `only` as of `epss`."""
    rows, read, skipped = Rows(), 0, 0
    for line in body.splitlines():
        if not line.strip():
            continue
        try:
            one = json.loads(line)
        except ValueError:  # not JSON, or not UTF-8
            one = None
        if not isinstance(one, dict) or not isinstance(one.get("ID"), str) or not isinstance(one.get("file_path"), str):
            skipped += 1
            continue
        read += 1
        if only is None or one["ID"].upper() in only:
            rows.setdefault(one["ID"].upper(), []).append({"file_path": one["file_path"]})
    if not read:
        raise Unreadable("no line of the index is a template's ID and file_path")
    rows.said = {"skipped": skipped} if skipped else {}
    return "rows", rows


def advisories(body):
    """GitHub's reviewed advisories, a JSON list (one window of `/advisories`): of each, its GHSA id, the CVE it names
    (None: none, or no CVE id), whether it is withdrawn, and what it says of that CVE as written: its GHSA id, its page
    and each of its vulnerabilities' package (ecosystem and name), vulnerable range and first patched version. Every
    CVE's, held or not. An advisory not of that form is passed and said (`passing`): what it adds is lost while it
    stays so. An empty list is a window that holds none."""
    made = loaded(body)
    if not isinstance(made, list):
        raise Unreadable("not the form of GitHub's list of advisories")
    return "advisories", passing([item(lambda one=one: advisory(one), "GitHub's list of advisories") for one in made])


def advisory(one):
    said = {"ghsa_id": one["ghsa_id"], "html_url": one["html_url"], "vulnerabilities": [
        {"package": {"ecosystem": each["package"]["ecosystem"], "name": each["package"]["name"]},
         "vulnerable_version_range": each["vulnerable_version_range"],
         "first_patched_version": each["first_patched_version"]} for each in one["vulnerabilities"]]}
    texts = [said["ghsa_id"], said["html_url"]] + [value for each in said["vulnerabilities"]
                                                   for value in each["package"].values()]
    versions = [each[key] for each in said["vulnerabilities"]
                for key in ("vulnerable_version_range", "first_patched_version")]
    if not all(isinstance(text, str) for text in texts) or not all(v is None or isinstance(v, str) for v in versions):
        raise TypeError("an advisory's id, page, package or versions")
    named = one["cve_id"]
    return {"ghsa_id": said["ghsa_id"], "withdrawn": one["withdrawn_at"] is not None, "said": said,
            "cve": named.upper() if isinstance(named, str) and CVE.fullmatch(named) else None}


def repositories(body):
    """GitHub's answer of repositories, each as its extract. Its text is its description and, on a line of their own,
    its topics; the CVE ids are those in its name, its description and its topics."""
    items = listed_in(body, "items", "not the form of GitHub's answer")
    return each([item(lambda one=one: repository(one), "GitHub's") for one in items])


def repository(one):
    if not all(isinstance(one.get(key), str) for key in ("full_name", "html_url", "name")):
        raise TypeError("a repository's name or address")
    description, topics = " ".join(str(one.get("description") or "").split()), " ".join(map(str, one.get("topics") or []))
    return Extract(str(one["id"]), when(one.get("created_at")), one["full_name"], one["html_url"],
                   "\n".join(part for part in (description, topics) if part), cves(one["name"], description, topics))


def delta(body):
    """The CVE list's delta log: [(an entry's own time as written, [(a CVE it names as new, its dateUpdated)],
    [(a CVE it names as updated, its dateUpdated)])], the oldest entry first. An entry whose time cannot be read (it
    is what a start's day is told by), or that is not of its form, is passed and said (`passing`): the cursor moves
    past it with the entries after it, and what it names is not read. None that can be read: the log cannot be."""
    made = loaded(body)
    if not isinstance(made, list):
        raise Unreadable("not the delta log's form")
    read = passing([item(lambda entry=entry: log_entry(entry), "the delta log's") for entry in made])
    read.sort(key=lambda entry: (when(entry[0]), entry[0]))  # by time: "…00Z" and "…00.500Z" sort wrong
    return read


def log_entry(entry):
    if when(entry["fetchTime"]) is None:
        raise ValueError(f"an entry of the delta log has no time: {entry['fetchTime']!r}")
    return (entry["fetchTime"],
            [(one["cveId"].upper(), when(one.get("dateUpdated"))) for one in entry["new"] if CVE.fullmatch(one["cveId"])],
            [(one["cveId"].upper(), when(one.get("dateUpdated"))) for one in entry.get("updated") or ()
             if CVE.fullmatch(one["cveId"])])


KEV_AS_WRITTEN = {"ransomware": "knownRansomwareCampaignUse", "due": "dueDate", "action": "requiredAction"}


def kev(body):
    """The catalog of attacked CVEs: per row its CVE, the day it was listed and the catalog's own words for it, and
    its ransomware flag, due date and required action as the catalog writes them (`KEV_AS_WRITTEN`); a row without
    one of these (absent or null) is kept without it, nothing standing in. A row with no CVE or no day, or not of its
    form, is passed and said (`passing`): the catalog takes no listing away, so it loses only what that row adds."""
    listed = listed_in(body, "vulnerabilities", "not the catalog's form")
    return passing([item(lambda row=row: kev_row(row), "the catalog's") for row in listed])


def kev_row(row):
    made = {"cve": row["cveID"].upper(), "added": when(row["dateAdded"]),
            "name": " ".join(str(row.get("vulnerabilityName") or "").split()),
            "text": " ".join(str(row.get("shortDescription") or "").split())} | {
        key: row[field] for key, field in KEV_AS_WRITTEN.items() if row.get(field) is not None}
    if made["added"] is None or not CVE.fullmatch(made["cve"]):
        raise ValueError(f"a row of the catalog has no CVE or no day: {made['cve']!r}")
    return made


def nvd(body):
    """NVD's answer: per CVE when it was published, its state at NVD and every CVSS score NVD holds for it, each
    with who gives it as NVD names them (NVD's own are by "nvd@nist.gov")."""
    rows = listed_in(body, "vulnerabilities", "not the form of NVD's answer")
    return each([item(lambda row=row: nvd_row(row["cve"]), "NVD's") for row in rows])


CPE_FIELD, CPE_QUOTE = re.compile(r"(?<!\\):"), re.compile(r"\\(.)")  # a CPE 2.3 name: a colon or any sign may be quoted


def nvd_row(cve):
    """One CVE of NVD's answer."""
    if not CVE.fullmatch(cve["id"]):
        raise ValueError(f"no CVE id: {cve['id']!r}")
    products = []  # the vendor and product of each CPE NVD calls vulnerable, once each, as NVD writes them
    for match in (match for configuration in cve.get("configurations") or () if isinstance(configuration, dict)
                  for node in configuration.get("nodes") or () if isinstance(node, dict)
                  for match in node.get("cpeMatch") or () if isinstance(match, dict)):
        fields = CPE_FIELD.split(match["criteria"]) if isinstance(match.get("criteria"), str) else []
        if match.get("vulnerable") is True and fields[:2] == ["cpe", "2.3"] and len(fields) > 4:
            pair = [CPE_QUOTE.sub(r"\1", field) for field in fields[3:5]]
            if not {"*", "-", ""} & set(pair) and pair not in products:
                products.append(pair)
    return {"cve": cve["id"].upper(), "published": when(cve.get("published")), "state": cve.get("vulnStatus"),
            "products": products,
            "scores": [{"by": metric.get("source"), "version": metric["cvssData"].get("version"),
                        "score": metric["cvssData"]["baseScore"], "vector": metric["cvssData"].get("vectorString")}
                       for key, metrics in (cve.get("metrics") or {}).items() if key.startswith("cvssMetric")
                       for metric in metrics or () if isinstance(metric, dict) and isinstance(metric.get("cvssData"), dict)
                       if finite(metric["cvssData"].get("baseScore")) is not None]}  # a score as text is no score


def record(body):
    """A CVE's record (CVE JSON 5): what the Processor keeps of it."""
    try:
        made = loaded(body)
        meta, cna = made["cveMetadata"], made["containers"].get("cna") or {}
        adp = entries(made["containers"].get("adp"))  # a part a record leaves empty (null) or writes oddly is no part
        parts = [cna, *adp]
        cve = meta["cveId"].upper()
        if not CVE.fullmatch(cve):
            raise KeyError(cve)
        return {
            "cve": cve, "whole": made, "state": meta.get("state"), "published": when(meta.get("datePublished")),
            # Beside the facts, not in them (Linking.record takes it out): it moves at every edit of the record.
            "updated": when(meta.get("dateUpdated")) or when(meta.get("datePublished")),
            "public": when(cna.get("datePublic")), "title": " ".join(str(cna.get("title") or "").split()),
            # The English one, or else the first there is.
            "description": next((" ".join(d["value"].split()) for d in sorted(
                (d for d in cna.get("descriptions") or () if isinstance(d, dict) and isinstance(d.get("value"), str)),
                key=lambda d: not str(d.get("lang") or "").lower().startswith("en"))), ""),
            "scores": [{"by": provider(part), "version": metric[key].get("version"),
                        "score": metric[key]["baseScore"], "vector": metric[key].get("vectorString")}
                       for part in parts if isinstance(part, dict) for metric in entries(part.get("metrics"))
                       for key in SCORES if isinstance(metric.get(key), dict)
                       if finite(metric[key].get("baseScore")) is not None],  # a score as text is no score
            "products": [{"vendor": a.get("vendor") if isinstance(a.get("vendor"), str) else None, "product": a["product"]}
                         for a in cna.get("affected") or () if isinstance(a, dict) and isinstance(a.get("product"), str)
                         and a["product"].strip()],
            "links": [r["url"] for r in cna.get("references") or () if isinstance(r, dict) and r.get("url")]
        } | written(cna) | added(adp)
    except (KeyError, TypeError, AttributeError) as error:
        raise Unreadable(f"not a CVE record's form: {error!r}") from None


PRODUCT = ("vendor", "product", "collectionURL", "packageName", "defaultStatus")  # what names an affected product


def entries(value):
    """The objects of a list a record writes; none where it writes something else, so that an odd part loses no record."""
    return [one for one in value if isinstance(one, dict)] if isinstance(value, list) else []


def written(cna):
    """The CNA's CWEs (each description that gives a CWE id), its version ranges (per affected product that writes any)
    and its typed links (each reference that writes tags; one with none has no type), as written; a piece the record
    does not write is not written. The links are not classed here: `links` (every reference's address, for
    `record_link`) and `mentions.references` stay as they are."""
    cwes = cwes_of(cna)
    versions = [{key: a[key] for key in PRODUCT if key in a} | {"versions": entries(a.get("versions"))}
                for a in entries(cna.get("affected")) if entries(a.get("versions"))]
    typed = [r for r in entries(cna.get("references")) if isinstance(r.get("tags"), list) and r["tags"]]
    return ({"cwes": cwes} if cwes else {}) | ({"versions": versions} if versions else {}) | (
        {"typed_links": typed} if typed else {})


def cwes_of(part):
    """Each description of a record part's problem types that gives a CWE id, as written."""
    return [d for p in entries(part.get("problemTypes")) for d in entries(p.get("descriptions"))
            if isinstance(d.get("cweId"), str) and d["cweId"]]


def provider(part):
    """Who wrote a record part, as its `providerMetadata.shortName` says; None where it says nothing that reads."""
    meta = part.get("providerMetadata")
    return meta.get("shortName") if isinstance(meta, dict) else None


# CISA's ADP container, told by what it states of itself. The checks' count over the kept records found four ADP
# providers: CISA-ADP (932 containers), the CVE Program Container (58), siemens-SADP (23) and redhat-SADP (6). Only
# CISA's is read; the other three are left alone.
CISA = "CISA-ADP"


def added(adp):
    """What CISA's container adds, as written and apart from the CNA's (`written`): its SSVC decision, the content of
    each of its `metrics[].other` entries of type "ssvc" (the options Exploitation, Automatable and Technical Impact,
    with its role, version and timestamp), and the CWEs it adds (`cwes_of`); a piece it does not write is not written."""
    cisa = [part for part in adp if provider(part) == CISA]
    ssvc = [m["other"]["content"] for part in cisa for m in entries(part.get("metrics"))
            if isinstance(m.get("other"), dict) and m["other"].get("type") == "ssvc"
            and isinstance(m["other"].get("content"), dict) and m["other"]["content"]]
    cwes = [d for part in cisa for d in cwes_of(part)]
    return ({"cisa_ssvc": ssvc} if ssvc else {}) | ({"cisa_cwes": cwes} if cwes else {})


# A distribution's change signal and its per-CVE lookups. Each lookup's answer is kept as the distribution gives it,
# cut only to what says something of a release's package.

def changes(body):
    """A change list (Red Hat's, SUSE's): `"<path of a CVE's file>","<when it changed>"` a line, newest first.
    {a CVE: (when its file last changed, in seconds; the file's path as the list gives it)}."""
    listed = {}
    for row in csv.reader(body.decode("utf-8").splitlines()):
        found = len(row) == 2 and CVE.search(row[0].rsplit("/", 1)[-1])
        changed = found and when(row[1])
        if changed is not None and found:
            cve = found[0].upper()
            if cve not in listed or changed > listed[cve][0]:
                listed[cve] = changed, row[0]
    if not listed and body.strip():
        raise Unreadable("no line of the change list names a CVE file and a time")
    return listed


def signal(body):
    """A feed that says only that something changed (Canonical's commits): when it last did, in seconds."""
    try:
        updated = ET.fromstring(body).find("{http://www.w3.org/2005/Atom}updated")
    except ET.ParseError as error:
        raise Unreadable(f"not a feed: {error}") from None
    changed = when(updated.text if updated is not None else None)
    if changed is None:
        raise Unreadable("the feed has no time of its last change")
    return changed


def redhat(body):
    """Red Hat's Security Data API: its fixed releases and its package states, as given."""
    made = loaded(body)
    if not isinstance(made, dict):
        raise Unreadable("not Red Hat's CVE answer")
    return {key: made.get(key) or [] for key in ("affected_release", "package_state")}


def suse(body):
    """SUSE's CSAF VEX: a row per product, package, status and (for a fixed one) version, each once; with the source
    package SUSE gives for the binary one (its purl's `upstream`), as given, where it gives one. A CSAF VEX document
    that gives no vulnerability (SUSE writes a file for a CVE before it says anything of a product: its file of
    CVE-2026-115838 on 12-13 was only `document`) says nothing: no row, as an OpenVEX file with no statement
    (`ubuntu_vex`)."""
    made = loaded(body)
    said = isinstance(made, dict) and isinstance(made.get("document"), dict) and made["document"].get("category") == "csaf_vex"
    if said and made.get("vulnerabilities", []) == []:
        return []
    try:
        status = made["vulnerabilities"][0]["product_status"]
        tree = made.get("product_tree", {}).get("relationships", [])
        branches = list(made.get("product_tree", {}).get("branches", []))
    except (KeyError, IndexError, TypeError, AttributeError):
        raise Unreadable("not a CSAF VEX document") from None
    parts = {one["full_product_name"]["product_id"]: (one["relates_to_product_reference"], one["product_reference"])
             for one in tree if isinstance(one, dict) and "full_product_name" in one}
    upstream = {}
    for branch, _ in walked(branches):
        product = branch.get("product") or {}
        purl = (product.get("product_identification_helper") or {}).get("purl") or ""
        # Percent-decoded only: a "+" stays one ("gtk+3"), as a purl writes it (a form reader would make it a space).
        given = [unquote(value) for key, _, value in (part.partition("=") for part in urlsplit(purl).query.split("&"))
                 if key == "upstream"] if isinstance(purl, str) else None
        if given and isinstance(product.get("product_id"), str):
            upstream[product["product_id"]] = given[0]
    rows, seen = [], set()
    for category, ids in status.items():
        for id in ids:
            product, package = parts.get(id) or (id.rsplit(":", 1) if ":" in id else (None, id))
            row = {"product": product, "package": package, "status": category}
            if category in ("fixed", "first_fixed", "recommended"):  # a fixed product names its build
                name, *version = package.rsplit("-", 2)
                if len(version) == 2:
                    row |= {"package": name, "version": "-".join(version)}
            if package in upstream:
                row["upstream"] = upstream[package]
            key = tuple(row.values())
            if key not in seen:
                seen.add(key)
                rows.append(row)
    return rows


def walked(branches):
    """Every branch of a CSAF product tree's `branches` with its path (the branches from the top down to it, itself
    last); one that is no object is passed over. The deepest of the last top branch first."""
    stack = [(branch, ()) for branch in branches]
    while stack:
        branch, above = stack.pop()
        if isinstance(branch, dict):
            path = above + (branch,)
            stack += [(one, path) for one in branch.get("branches") or []]
            yield branch, path


# CSAF 2.0, the OASIS Standard of 18 November 2022, read as it says and as nothing else (no vendor's shortcut). The
# sections followed, each with the property it is about:
# 3.2.1 `document`, its required members `category`, `csaf_version`, `publisher`, `title`, `tracking` (3.2.1.3, 3.2.1.4,
#   3.2.1.8, 3.2.1.11, 3.2.1.12); 3.2.1.4: `csaf_version` is "2.0". Neither `product_tree` nor `vulnerabilities` is
#   required (3.2).
# 3.2.2 `product_tree`: 3.2.2.1 `branches` (the branches type, 3.1.2: `category`, `name`, and `branches` or a `product`;
#   3.1.2.2 its categories, of which `product_version` names one version and `product_version_range` a range);
#   3.2.2.2 `full_product_names`; 3.2.2.3 `product_groups` (`group_id`, `product_ids`); 3.2.2.4 `relationships` (a
#   `full_product_name` made of `product_reference` placed in `relates_to_product_reference`). A full product name
#   (3.1.3) is a `name` and a `product_id`.
# 3.2.3 `vulnerabilities`: 3.2.3.2 `cve` (`^CVE-[0-9]{4}-[0-9]{4,}$`); 3.2.3.6 `ids`; 3.2.3.9 `product_status`, its eight
#   lists of product ids; 3.2.3.12 `remediations` (`category`, `details`, `product_ids`, `group_ids`); 3.2.3.13
#   `scores` (`products`, `cvss_v3`, `cvss_v2`, each a CVSS object with `version`, `baseScore`, `vectorString`).
# The texts: the document's `title`, its `publisher`'s `name`, its `tracking`'s `id`, `status`, `version`,
#   `initial_release_date`, `current_release_date` and `revision_history` (`number`, `date`, `summary`), its
#   `acknowledgments` (3.2.1.1: `names`, `organization`, `summary`), `notes` and `references` (3.2.1.7, 3.2.1.9); a
#   vulnerability's `title` (3.2.3.15), `cwe` (3.2.3.3: `id`, `name`), `notes` (3.2.3.8: `category`, `title`, `text`),
#   `threats` (3.2.3.14: `category`, `details`, `date`), `references` (3.2.3.10: `url`, `summary`) and
#   `acknowledgments` (3.2.3.1); a CVSS object's `baseSeverity` and `temporalScore`.
CSAF_DOCUMENT = {"category": str, "csaf_version": str, "publisher": dict, "title": str, "tracking": dict}
CSAF_STATES = ("first_affected", "first_fixed", "fixed", "known_affected", "known_not_affected", "last_affected",
               "recommended", "under_investigation")
CSAF_FIXED = ("first_fixed", "fixed")  # of 3.2.3.9's states, those whose product contains the fix
CSAF_VERSIONS = ("product_version", "product_version_range")  # of 3.1.2.2's branch categories, those of a version
# A part's lists of texts: (the members an object is kept for, any one of them; its other members).
CSAF_TEXTS = {"notes": (("text",), ("category", "title")), "threats": (("details",), ("category", "date")),
              "references": (("url",), ("summary",)), "acknowledgments": (("names", "organization", "summary"), ()),
              "revision_history": (("summary",), ("number", "date"))}


def named(value):
    """The ids of a list of ids, as written; none where it writes something else."""
    return [one for one in value if isinstance(one, str)] if isinstance(value, list) else []


class Advisory(list):
    """A CSAF document's blocks (`csaf`); `document`, what the document says of itself, as written."""
    document = {}


def member(one, name):
    """A member of a CSAF object as written, where it is of its type (an acknowledgment's `names` a list of texts, of
    which those that are text; any other a text); None where it is not, or says nothing."""
    if name == "names":
        return named(one.get(name)) or None
    return one.get(name) or None if isinstance(one.get(name), str) else None


def texts(part, into, *keys):
    """A CSAF part's lists of texts of `keys` (of `CSAF_TEXTS`) into `into`, as written: an object with none of the
    members it is kept for is left out, and so is each member that is not of its type; one that is there already is
    not added again."""
    for key in keys:
        needed, more = CSAF_TEXTS[key]
        for one in entries(part.get(key)):
            said = {name: value for name in needed + more if (value := member(one, name)) is not None}
            if any(name in said for name in needed) and said not in into.setdefault(key, []):
                into[key].append(said)


def csaf(body):
    """A CSAF 2.0 document, by its specification: a block per CVE (one that several vulnerabilities give, as Fortinet's
    files do, is one block) and one per vulnerability with no CVE (its `ids` beside it), in the document's order.
    A block's lines: each product id its `product_status` gives, with its state, and the product's `name` and the
    `branches` above it where the product tree names the id (as [category, name], as written; a product placed in
    another has the placed one's), and for a fixed state the version its `product_version` branch names (`fixed`). Its
    remediations and its CVSS scores, each with the product ids it names (a group's as the tree gives them), as
    written, a score with its severity and temporal score where it writes them. Its texts where it writes any
    (`titles`, `cwes` and `texts`), each once and as written. Nothing is made of a name or a text: an id the tree does
    not name is a line of the id alone. The blocks are an `Advisory`, whose `document` holds the document's title, its
    publisher's name, its aggregate severity's text, its tracking's id, status, version, release dates and revisions,
    and its own texts, as written; a block its vulnerabilities' `release_dates` and `discovery_dates` too.
    Left out, as only pointing inside the file or classing a text: a threat's `product_ids` and `group_ids`, a note's
    `audience`, a reference's `category`, the document's `category`, `distribution` and `lang`, `tracking.generator`
    and `aliases`, a vulnerability's `flags` and `involvements`.
    `Unreadable` for a body that is not CSAF 2.0 by its own `csaf_version` and required members."""
    made = loaded(body)
    document = made.get("document") if isinstance(made, dict) else None
    if not isinstance(document, dict):
        raise Unreadable("not a CSAF document: no document object")
    if document.get("csaf_version") != "2.0":
        raise Unreadable(f"not CSAF 2.0: csaf_version {document.get('csaf_version')!r}")
    wrong = [key for key, kind in CSAF_DOCUMENT.items() if not isinstance(document.get(key), kind)]
    if wrong:
        raise Unreadable(f"not CSAF 2.0: the document writes no {', '.join(wrong)} of its type")
    tree = made.get("product_tree") if isinstance(made.get("product_tree"), dict) else {}
    products = {}  # a product id: (its name, the branches above it)
    for branch, path in walked(entries(tree.get("branches"))):
        product = branch.get("product")
        if isinstance(product, dict) and isinstance(product.get("product_id"), str):
            products.setdefault(product["product_id"], (product.get("name"), path))
    for product in entries(tree.get("full_product_names")):
        if isinstance(product.get("product_id"), str):
            products.setdefault(product["product_id"], (product.get("name"), ()))
    for one in entries(tree.get("relationships")):
        product, placed = one.get("full_product_name"), one.get("product_reference")
        if isinstance(product, dict) and isinstance(product.get("product_id"), str):
            path = products.get(placed, (None, ()))[1] if isinstance(placed, str) else ()
            products.setdefault(product["product_id"], (product.get("name"), path))
    groups = {group["group_id"]: named(group.get("product_ids")) for group in entries(tree.get("product_groups"))
              if isinstance(group.get("group_id"), str)}

    def line(state, id):
        name, path = products.get(id, (None, ()))
        given = {"status": state, "id": id} | ({"product": name} if isinstance(name, str) else {})
        if path:
            given["branches"] = [[branch.get("category"), branch.get("name")] for branch in path]
        versions = [branch.get("name") for branch in path if branch.get("category") == "product_version"]
        if state in CSAF_FIXED and versions and isinstance(versions[-1], str):
            given["fixed"] = versions[-1]
        return given

    def add(listed, one):
        if one not in listed:
            listed.append(one)

    blocks, of_cve, tracking, severity = Advisory(), {}, document["tracking"], document.get("aggregate_severity")
    blocks.document = {"title": document["title"]} | {key: value for key, value in (
        ("publisher", member(document["publisher"], "name")),
        ("aggregate_severity", member(severity, "text") if isinstance(severity, dict) else None),
        *((key, member(tracking, key)) for key in ("id", "status", "version", "initial_release_date",
                                                    "current_release_date"))) if value is not None}
    texts(tracking, blocks.document, "revision_history")
    texts(document, blocks.document, "acknowledgments", "notes", "references")  # a document writes no threats
    for vulnerability in entries(made.get("vulnerabilities")):
        cve = vulnerability.get("cve")
        cve = cve.upper() if isinstance(cve, str) and CVE.fullmatch(cve) else None
        block = of_cve.get(cve)
        if block is None:
            block = {"cve": cve} | ({} if cve else {"ids": entries(vulnerability.get("ids"))}) | {
                "lines": [], "remediations": [], "scores": []}
            blocks.append(block)
            if cve:
                of_cve[cve] = block
        title, cwe = vulnerability.get("title"), vulnerability.get("cwe")
        if isinstance(title, str):
            add(block.setdefault("titles", []), title)
        if isinstance(cwe, dict) and isinstance(cwe.get("id"), str):
            add(block.setdefault("cwes", []),
                {key: cwe[key] for key in ("id", "name") if isinstance(cwe.get(key), str)})
        for key in ("release_date", "discovery_date"):
            if (value := member(vulnerability, key)) is not None:
                add(block.setdefault(f"{key}s", []), value)
        texts(vulnerability, block, "notes", "threats", "references", "acknowledgments")
        status = vulnerability.get("product_status")
        for state, listed in (status.items() if isinstance(status, dict) else ()):
            for id in named(listed) if state in CSAF_STATES else ():
                add(block["lines"], line(state, id))
        for remedy in entries(vulnerability.get("remediations")):
            # A group the tree does not name stays its id as written.
            listed = named(remedy.get("product_ids")) + [id for group in named(remedy.get("group_ids"))
                                                         for id in groups.get(group, [group])]
            add(block["remediations"], {"category": remedy.get("category"), "details": remedy.get("details"),
                                        "products": list(dict.fromkeys(listed))})
        for score in entries(vulnerability.get("scores")):
            for given in (score.get(key) for key in ("cvss_v3", "cvss_v2")):
                if isinstance(given, dict) and finite(given.get("baseScore")) is not None:  # a score as text is none
                    severity, temporal = member(given, "baseSeverity"), finite(given.get("temporalScore"))
                    add(block["scores"], {"cvss": given.get("version"), "score": given["baseScore"],
                                          "vector": given.get("vectorString"), "products": named(score.get("products"))}
                        | ({"severity": severity} if severity is not None else {})
                        | ({"temporal": temporal} if temporal is not None else {}))
    return blocks


def spoken(*parts):
    """The parts that are text, on one line: what is written as anything else is not written."""
    return " ".join(part for part in parts if isinstance(part, str))


def csaf_text(advisory):
    """The text of a page that is a CSAF 2.0 document, made by rule from what `csaf` reads of it: plain lines, a fact a
    line, the document's first, then a group per CVE (headed by the CVE, or by the ids of a vulnerability with none):
    its titles, CWEs, notes, threats, references and acknowledgments, its product lines a line per state (in the order
    the states come), its remediations and its scores. A product is its name (its id where the tree names none) with
    the name of its version branch beside it (for a fixed state, its fixed version), or the name alone where the
    version is one of its words, or the version alone where it holds the name, as Fortinet's range
    "FortiAnalyzer/>=7.6.0|<=7.6.4" holds its name "FortiAnalyzer": a range is never lost and no name is written
    twice. Every text as written, and nothing in place of what is not text."""
    def told(part):
        return ([spoken("revision", one.get("number"), one.get("date")) + f": {one['summary']}"
                 for one in part.get("revision_history", ())]
                + [f"{one.get('title') or one.get('category') or 'note'}: {one['text']}" for one in part.get("notes", ())]
                + [spoken(one.get("category") or "threat", f"({one['date']})" if "date" in one else None)
                   + f": {one['details']}" for one in part.get("threats", ())]
                + [spoken("reference:", one["url"], one.get("summary")) for one in part.get("references", ())]
                + ["acknowledgment: " + "; ".join(said for said in (
                    ", ".join(one.get("names", ())), one.get("organization"), one.get("summary")) if said)
                   for one in part.get("acknowledgments", ())])

    def product(line):
        name = line.get("product", line["id"])
        versions = [named for category, named in line.get("branches", ()) if category in CSAF_VERSIONS
                    and isinstance(named, str)]
        version = line.get("fixed") or (versions[-1] if versions else None)
        return (name if not version or version in name.split() else version if name in version
                else f"{name} ({version})")

    # A remediation's and a score's products as the lines show them: a product id alone says nothing to a reader.
    shown = {line["id"]: product(line) for block in advisory for line in block["lines"]}

    def products(given):
        named = dict.fromkeys(shown.get(id, id) for id in given["products"])
        return f" ({', '.join(named)})" if named else ""

    document = advisory.document
    lines = [f"{key}: {document[key]}" for key in ("id", "title", "publisher", "aggregate_severity", "status", "version",
                                                   "initial_release_date", "current_release_date")
             if key in document] + told(document)
    for block in advisory:
        states = {}
        for line in block["lines"]:
            states.setdefault(line["status"], {})[product(line)] = None
        lines += ["", block["cve"] or spoken(*(value for one in block.get("ids", ())
                                              for value in (one.get("system_name"), one.get("text"))))]
        lines += [f"title: {title}" for title in block.get("titles", ())]
        lines += [f"{key}: {value}" for key in ("release_date", "discovery_date") for value in block.get(f"{key}s", ())]
        lines += [spoken("cwe:", cwe["id"], cwe.get("name")) for cwe in block.get("cwes", ())]
        lines += told(block)
        lines += [f"{state}: {'; '.join(named)}" for state, named in states.items()]
        lines += [f"{spoken(remedy['category']) or 'remediation'}{products(remedy)}: {remedy['details']}"
                  for remedy in block["remediations"] if isinstance(remedy["details"], str)]
        lines += [f"{spoken('CVSS', score['cvss'])}: " + spoken(
                      str(score["score"]), score.get("severity"),
                      f"temporal {score['temporal']}" if "temporal" in score else None, score["vector"]) + products(score)
                  for score in block["scores"]]
    return "\n".join(lines) + "\n"


def ubuntu_vex(body):
    """Canonical's OpenVEX file: a row per release and source package of each statement, as given."""
    made = loaded(body)
    if not isinstance(made, dict) or not isinstance(made.get("statements"), list):
        raise Unreadable("not an OpenVEX document")
    rows = []
    for statement in made["statements"]:
        said = {key: statement[key] for key in ("status", "justification", "impact_statement", "action_statement")
                if statement.get(key)}
        for product in statement.get("products") or ():
            found = PURL.fullmatch(product.get("@id", ""))
            if found and found["arch"] == "source":  # a version is percent-encoded in a purl ("1%3A9.6p1"), if given
                version = unquote(found["version"]) if found["version"] else None
                rows.append({"release": found["release"], "package": found["name"], "version": version} | said)
    return rows


PURL = re.compile(r"pkg:deb/ubuntu/(?P<name>[^@?]+)(?:@(?P<version>[^?]+))?\?arch=(?P<arch>[^&]+)&distro=(?P<release>.+)")


def ubuntu_cve(body):
    """Ubuntu's CVE API (auxiliary, asked once a lookup): a row per package and release, as given."""
    made = loaded(body)
    if not isinstance(made, dict) or not isinstance(made.get("packages"), list):
        raise Unreadable("not Ubuntu's CVE answer")
    return [{"package": package.get("name")} | status for package in made["packages"]
            for status in package.get("statuses") or ()]


def notices(body):
    """Ubuntu's notices (`notices.json`), newest first: each notice's id, when it was published (seconds), the CVEs it
    names and its source packages per release with their versions, as given, and the pockets its binaries of that
    version name (the source package's entry names none; Ubuntu Pro's are esm-apps and esm-infra). A notice with no id
    or time, or not of its form, is passed and said (`passing`): a notice is kept by its id, and one kept before stays."""
    made = loaded(body)
    if not isinstance(made, dict) or not isinstance(made.get("notices"), list):
        raise Unreadable("not Ubuntu's notice list")
    return passing([item(lambda one=one: notice(one), "Ubuntu's") for one in made["notices"]])


def notice(one):
    published = when(one.get("published"))
    if not isinstance(one.get("id"), str) or published is None:
        raise ValueError(f"a notice with no id or time: {str(one)[:200]}")
    return {"id": one["id"], "published": published,
            "cves": sorted({cve.upper() for cve in one.get("cves_ids") or [] if CVE.fullmatch(cve)}),
            "packages": [{"release": release, "package": entry["name"], "version": entry["version"]}
                         | pockets(entries, entry["version"])
                         for release, entries in (one.get("release_packages") or {}).items()
                         for entry in entries if entry.get("is_source")]}


def pockets(entries, version):
    """{"pockets": [...]} of the binary entries of this version that name one; {} when none does."""
    named = sorted({e["pocket"] for e in entries if not e.get("is_source") and e.get("version") == version
                    and isinstance(e.get("pocket"), str)})
    return {"pockets": named} if named else {}


LOOKUPS = {"redhat": redhat, "suse": suse, "ubuntu-vex": ubuntu_vex, "ubuntu-cve": ubuntu_cve}
# The readers a feed-kind Source's entry may name (`reader`), each giving the Extracts of its answer.
NAMED = {"feed": feed, "sonicwall": sonicwall, "list": listed, "headings": headings, "months": months, "posts": posts}
# Of those, the readers whose entry is the whole of what its address says: its text is kept as the page of its address
# (`Linking.whole`). That the address is never asked is its host's entry's word (`own_pages = false`), which the
# settings ask of a Source read so.
WHOLE = ("posts",)
# Of the named readers, those of a list page: each reads its Markdown copy as the Source's entry says, and "posts"
# the page as received beside it (for each post's time, and as the witness of which posts the page holds).
COPIED = {"list": lambda text, own, body=None: listed(text, own["columns"]),
          "headings": lambda text, own, body=None: headings(text), "months": lambda text, own, body=None: months(text),
          "posts": lambda text, own, body=None: posts(text, body)}
# The readers a facts Source's entry may name (`reader`), each giving ("rows", its Rows) of the held CVEs; GitHub's
# advisories ("advisories", each advisory) of every CVE, held or not, which a window's answer is read for whole.
FACTS = {"epss": epss, "nuclei": nuclei, "github-advisories": lambda body, held=None: advisories(body)}
CARRIED = ("nuclei",)  # those whose facts the document carries: a change marks the Incident `fact` (EPSS's no)
# Those whose change marks the Incident `fact`: the carried, and GitHub's advisories (what the document shows of them
# is not built).
MARKED = CARRIED + ("github-advisories",)


def lined(rows):
    """Whether a lookup's answer has any line."""
    return any(rows.values()) if isinstance(rows, dict) else bool(rows)
