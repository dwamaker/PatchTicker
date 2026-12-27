"""HTML bytes in, Markdown text out: what no reader sees is removed, and what the page itself marks as its surroundings
(menus, its own header and footer, side columns, readers' comments, a tag cloud, advertisements); then the rest is converted mechanically.

Nothing here picks a main part or weighs what the page says; that is the Processor's. The cleaning follows the list
Scrapling's documentation gives (its approach, none of its code); the conversion is markdownify's.

A PDF's bytes in, its text out, page after page (pypdf's reading), up to a bound of pages and one of characters."""

import io
import logging
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup, Comment
from bs4.dammit import EncodingDetector
from markdownify import ATX, MarkdownConverter
from pypdf import PdfReader

logging.getLogger("pypdf").setLevel(logging.ERROR)  # what it says of a malformed file goes into the answer's reason
HTML = {"text/html", "application/xhtml+xml"}
PDF, UNSTATED = "application/pdf", (None, "application/octet-stream")  # a PDF sent with no type of its own is one too
ZERO_WIDTH = dict.fromkeys((0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))
HIDDEN_STYLE = re.compile(r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\b", re.IGNORECASE)
CHARSET = re.compile(r"""charset\s*=\s*["']?([^"';\s]+)""", re.IGNORECASE)
AROUND = {"navigation", "banner", "contentinfo", "search", "complementary"}  # ARIA roles of a page's surroundings
# Page noise the Summarizer would read as the article: the readers' comments (WordPress's and Disqus's ids and
# classes), a tag cloud, an advertisement's label with the box it labels.
COMMENT_IDS, COMMENT_CLASSES = {"comments", "disqus_thread", "respond"}, {"comments-area", "commentlist", "comment-list",
                                                                          "comment-respond"}
TAG_CLOUDS, AD_LABELS = {"tag-cloud", "tagcloud"}, {"advertisement", "광고"}
INLINE = re.compile(r"\s*data:", re.IGNORECASE)
CELL, CELL_BOUND = ("td", "th"), ("td", "th", "tr", "table", "template")


class Page(BeautifulSoup):
    """A page's tree as Python's parser reads it, with HTML's own rule for a table cell: an end tag a page may leave out
    (a `td`'s or `th`'s, before the next cell or the row's end) ends the cell at the next cell's start. The row's end
    ends it already. A cell is ended by a cell of its own row only, not by one inside a table, row or template in it."""

    def handle_starttag(self, name, *args, **kwargs):
        if name in CELL:
            last = next((tag for tag in reversed(self.tagStack) if tag.name in CELL_BOUND), None)
            if last is not None and last.name in CELL:
                self.handle_endtag(last.name)
        return super().handle_starttag(name, *args, **kwargs)


def content_type(headers):
    """(the media type, the charset it states or None) of an answer; (None, None) when it states no type."""
    for name, value in headers or ():
        if name.lower() == "content-type":
            stated = CHARSET.search(value)
            return value.split(";")[0].strip().lower(), stated and stated.group(1)
    return None, None


def unseen(tag):
    return (tag.name in ("script", "style", "template") or tag.has_attr("hidden")
            or str(tag.get("aria-hidden", "")).strip().lower() == "true"
            or bool(HIDDEN_STYLE.search(str(tag.get("style", "")))))


def around(tag):
    """What a page marks as its surroundings and not its content: menus, the page's own header and footer, its side
    columns, its readers' comments and tag cloud, an advertisement (an element whose whole text is its label: the
    label and what it boxes). Told by the markup alone, and the one label; a header, a footer or an aside inside the
    content (`main`, `article`) stays."""
    if tag.name == "nav" or str(tag.get("role", "")).strip().lower() in AROUND:
        return True
    marks = {str(tag.get("id", "")).strip().lower()} | {str(c).lower() for c in tag.get("class") or ()}
    if str(tag.get("id", "")).strip().lower() in COMMENT_IDS or marks & (COMMENT_CLASSES | TAG_CLOUDS):
        return True
    if tag.name not in ("html", "body", "main", "article") and " ".join(tag.get_text().split()).lower() in AD_LABELS:
        return True
    return tag.name in ("header", "footer", "aside") and not any(
        parent.name in ("main", "article") or str(parent.get("role", "")).strip().lower() == "main" for parent in tag.parents)


def convert(body, charset, address, surroundings=False):
    # The encoding the answer states, then the one the page states: text that is not valid in it is not guessed
    # at. With none stated anywhere it is read as UTF-8, and a byte that is none costs its character, not the page
    # (as a plain-text page's: the Processor's `plain_text`).
    stated = charset or EncodingDetector.find_declared_encoding(body, is_html=True)
    text = body.decode(stated) if stated else body.decode("utf-8", "replace")
    page = Page(text.translate(ZERO_WIDTH), "html.parser")
    for comment in page.find_all(string=lambda node: isinstance(node, Comment)):
        comment.extract()
    for tag in page.find_all(lambda tag: unseen(tag) or (not surroundings and around(tag))):
        if not tag.decomposed:  # it may have gone with an element around it
            tag.decompose()

    for image in page.find_all("img", src=INLINE):  # an image written into the page is no address: its text stays
        image.replace_with(image.get("alt", ""))
    page.smooth()  # the text around what was removed is one piece again, so it leaves no run of empty lines
    based = page.find("base", href=True)
    base = urljoin(address, based["href"].strip()) if based else address
    for name, attribute in (("a", "href"), ("img", "src")):
        for tag in page.find_all(name, attrs={attribute: True}):
            try:
                tag[attribute] = urljoin(base, tag[attribute].strip())
            except ValueError:  # an address no one can resolve stays as the page wrote it
                pass

    title = next((tag for tag in page.find_all("title") if not tag.find_parent("svg")), None)
    first = " ".join(title.extract().get_text().split()) if title else ""
    converter = MarkdownConverter(heading_style=ATX, escape_underscores=False, escape_asterisks=False)
    return f"{first}\n\n{converter.convert_soup(page).strip()}\n"


def pdf_text(body, pages, characters):
    """A PDF's text, its pages one after another with a blank line between. Refused with the reason (ValueError): an
    encrypted one, one of more pages than `pages`, one of more text than `characters`."""
    reader = PdfReader(io.BytesIO(body))
    if reader.is_encrypted:
        raise ValueError("an encrypted PDF")
    if pages is not None and len(reader.pages) > pages:
        raise ValueError(f"more than pdf_max_pages: {len(reader.pages)} pages ({pages})")
    texts, size = [], 0
    for page in reader.pages:
        texts.append(page.extract_text().strip())
        size += len(texts[-1])
        if characters is not None and size > characters:
            raise ValueError(f"more text than pdf_max_characters ({characters})")
    return "\n\n".join(text for text in texts if text) + "\n"


def markdown(body, headers, address, status, least=0, most=None, pages=None, characters=None):
    """(Markdown, None) for an HTML answer; (None, why) for an HTML answer that is not converted; (None, None) for
    anything else. The first line is the page's title (empty when it has none), the page follows after a blank line.
    A PDF's text is kept the same way (no title line), bounded by `pages` and `characters` and not by `most`."""
    kind, charset = content_type(headers)
    pdf = body is not None and (kind == PDF or kind in UNSTATED and body.startswith(b"%PDF-"))
    if body is None or not pdf and kind not in HTML:
        return None, None
    if not 200 <= status < 300:  # what a host sends with a refusal is not the page that was asked for
        return None, f"status {status}"
    if not pdf and most is not None and len(body) > most:  # converting takes about a second a MB
        return None, f"larger than markdown_max_bytes: {len(body)} bytes ({most})"
    try:
        text = pdf_text(body, pages, characters) if pdf else convert(body, charset, address)
        if not pdf and len(text.strip()) < least:  # its content may sit in what it marks as its surroundings: the whole page then
            text = convert(body, charset, address, surroundings=True)
        text.encode("utf-8")  # a charset may decode to half a character pair, which no store can write
    except Exception as error:  # a page too deep, an unknown or wrong encoding, a parser's own failure
        return None, f"{type(error).__name__}: {error}"[:500]
    size = len(text.strip())
    if size < least:  # a page that shows nothing without JavaScript: a title and "Loading"
        return None, f"next to empty: {size} characters, under markdown_min_characters ({least})"
    return text, None
