"""raw.githubusercontent.com did not. The Summarizer names the raw file in place of the page and shows it under the
Mention's own address, as it does SonicWall's API (`sonicwall.py`): the Mention keeps its github.com link and the
Fetcher knows nothing of it. The Summarizer's reading, which the Publisher reads an Incident with too, reads it."""

from urllib.parse import urlsplit

from pipeline.records import cve_of

HOSTS = ("github.com", "www.github.com")
RAW = "https://raw.githubusercontent.com/"
# A file the raw host serves as bytes gives the Summary nothing to read: its code page is named as it is.
NOT_TEXT = (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".zip", ".gz", ".tgz", ".bz2", ".xz",
            ".7z", ".rar", ".tar", ".jar", ".whl", ".exe", ".dll", ".so", ".bin", ".o", ".class", ".mp4", ".mov",
            ".pcap", ".pcapng", ".docx", ".xlsx", ".pptx")


def raw(page):
    """The raw file of a github.com code page (fragment and query dropped, the rest of the path whole: a branch name
    may hold slashes); None for any other address, for a file that is not text, and for a CVE record (it would be
    worked as the record)."""
    parts = urlsplit(page)
    path = parts.path.split("/")  # "", owner, repository, "blob", the branch and the file's path
    if parts.scheme != "https" or parts.netloc.lower() not in HOSTS or len(path) < 6 or path[3] != "blob" \
            or not all(path[1:]) or path[-1].lower().endswith(NOT_TEXT):
        return None
    address = RAW + "/".join(path[1:3] + path[4:])
    return None if cve_of(address) else address
