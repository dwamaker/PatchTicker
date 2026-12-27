"""The site's distribution rows, made by the Processor: what the Processor keeps of each distribution for a CVE (`fact`,
under the Source's name, as its reader gave it) made into the rows `web/board.mjs` `distroTable` reads, and the credit
line. The release table, each distribution's page, states and credit are a file kept by hand beside the settings
(`distributions.json`)."""

import datetime
import json
import re

FIXED, NOT_AFFECTED, NOT_FIXED, WONT_FIX = "fixed", "not_affected", "not_fixed", "wont_fix"
STATES = (FIXED, NOT_AFFECTED, NOT_FIXED, WONT_FIX)  # the site's four (`web/board.mjs` distroStates)
RHEL_CPE = re.compile(r"cpe:/[ao]:redhat:enterprise_linux:(\d+)(?:\.\d+)?(?::|$)")
NEVRA = re.compile(r"(.+)-(\d+):([^-]+-[^-]+?)(?:\.src\.rpm)?$")
CREDIT = ("name", "url", "licence", "licence_url")
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")


class TableError(ValueError):
    pass


def dicts(listed):
    """The rows of a list that are tables: one of another shape is passed, not the whole answer."""
    return [row for row in listed if isinstance(row, dict)] if isinstance(listed, list) else []


def text(value):
    return value if isinstance(value, str) else ""


def version(epoch, rest):
    return rest if epoch == "0" else f"{epoch}:{rest}"


def redhat(facts, states):
    """(release, package, state, version, listed) of Red Hat's answer: its fixed builds (a NEVRA, a module's or a
    container's build is no row) and its package states, each of a RHEL release."""
    for row in dicts(facts.get("affected_release")):
        release, nevra = RHEL_CPE.match(text(row.get("cpe"))), NEVRA.match(text(row.get("package")))
        if release and nevra:
            yield release[1], nevra[1], FIXED, version(nevra[2], nevra[3]), False
    for row in dicts(facts.get("package_state")):
        release, state = RHEL_CPE.match(text(row.get("cpe"))), text(row.get("fix_state"))
        if release and state in states and isinstance(row.get("package_name"), str):
            yield release[1], row["package_name"], states[state], "", False


def suse(facts, states):
    """(release, package, state, version, listed) of SUSE's answer: a binary package shows as the source package SUSE
    gives for it (its purl's `upstream`) with that one's version; one with none stays the binary, `listed` with the
    others of its release, state and version."""
    for row in dicts(facts):
        status, package, given = row.get("status"), row.get("package"), row.get("upstream")
        state = states.get(status) if isinstance(status, str) else None
        if state is None or not isinstance(package, str) or not isinstance(row.get("product"), str):
            continue
        if isinstance(given, str):
            source = NEVRA.match(given)
            yield (row["product"], source[1], state, version(source[2], source[3]) if state == FIXED else "", False) \
                if source else (row["product"], given.removesuffix(".src.rpm"), state, "", False)
        else:
            yield row["product"], package, state, (row.get("version") or "") if state == FIXED else "", True


def debian(facts, states):
    """(release, package, state, version, listed) of Debian's tracker: resolved is fixed in its version, and a fixed
    version "0" says the release was never affected; open is not fixed yet; any other status (undetermined) gives no
    row."""
    for row in dicts(facts):
        state = states.get(text(row.get("status")))
        if state is None or not isinstance(row.get("package"), str) or not isinstance(row.get("release"), str):
            continue
        given = text(row.get("fixed_version")) if state == FIXED else ""
        yield (row["release"], row["package"], NOT_AFFECTED, "", False) if given == "0" else             (row["release"], row["package"], state, given, False)


def alpine(facts, states):
    """(release, package, state, version, listed) of Alpine's secdb: a CVE listed under a version is fixed in it, under
    "0" it never applied; secdb has no "not fixed yet"."""
    for row in dicts(facts):
        given = row.get("version")
        if isinstance(row.get("package"), str) and isinstance(row.get("release"), str) and isinstance(given, str):
            yield (row["release"], row["package"], NOT_AFFECTED, "", False) if given == "0" else                 (row["release"], row["package"], FIXED, given, False)


def arch(facts, states):
    """(release, package, state, version, listed) of Arch's issue list: one release, "rolling" (Arch has no other);
    each package of a group with the group's status, and its fix's version when fixed."""
    for row in dicts(facts):
        state = states.get(text(row.get("status")))
        if state is not None and isinstance(row.get("package"), str):
            yield "rolling", row["package"], state, text(row.get("fixed")) if state == FIXED else "", False


def ubuntu(said, entry, reads, hours):
    """(release, package, state, version, listed) of Ubuntu's three Sources, in the table's order: the VEX file, the CVE
    API (asked once), the notices. The file's rows, a not-fixed one the CVE API calls ignored made will-not-fix; with
    no file, the CVE API's rows of the pockets shown. A notice's fix (not a regression notice, not one only in Ubuntu
    Pro) stands over the file's row of its release and package until the file is read `hours` after the notice; the
    newest notice of each stands. A kernel CVE keeps the generic kernel and its HWE kernels when the generic one has a
    row of any release, shown or not, looked at over all of a CVE's rows."""
    files, once, notices = entry["sources"]
    states, pockets = entry["states"], set(entry["pockets"])
    asked = {}
    for row in dicts(said.get(once)):
        state, pocket = states.get(text(row.get("status"))), row.get("pocket")
        if state and isinstance(row.get("package"), str) and (pocket is None or pocket in pockets):
            asked[text(row.get("release_codename")), row["package"]] = (state, text(row.get("description")))
    if once in said and files not in said:
        made = {key: (state, given if state == FIXED else "") for key, (state, given) in asked.items()}
    else:
        made = {}
        for row in dicts(said.get(files)):
            state = states.get(text(row.get("status")))
            if not state or row.get("justification") == "component_not_present" or not isinstance(row.get("package"), str):
                continue
            key = text(row.get("release")), row["package"]
            if state == NOT_FIXED and asked.get(key, ("",))[0] == WONT_FIX:
                state = WONT_FIX
            made[key] = (state, text(row.get("version")) if state == FIXED else "")
    read, standing = reads.get(files), {}
    for row in dicts(said.get(notices)):
        published, given = row.get("published"), row.get("pockets")
        if (row.get("names_cve") is False or not isinstance(published, (int, float)) or not isinstance(row.get("package"), str)
                or isinstance(given, list) and not pockets & set(given)
                or isinstance(read, (int, float)) and read >= published + hours * 3600):
            continue
        key = text(row.get("release")), row["package"]
        if key not in standing or standing[key][0] < published:
            standing[key] = (published, text(row.get("version")))
    made |= {key: (FIXED, given) for key, (_, given) in standing.items()}
    if any(package == "linux" for _, package in made):
        made = {key: value for key, value in made.items() if key[1] == "linux" or key[1].startswith("linux-hwe-")}
    for (release, package), (state, given) in made.items():
        yield release, package, state, given, False


def later(said, table):
    """{(distribution, release, package): (version, notice)} of a CVE's regression notices (Ubuntu's USN-N-k naming no
    CVE, kept by the Processor on the CVEs of a kept USN-N-1 of the same release and package, `runner.noticed`): the
    newest of each by publication, not one only in Ubuntu Pro. It never replaces a fix and never gives way to the
    file: `rows` adds it to that release's and package's fixed row."""
    found = {}
    for distribution, entry in table.items():
        if entry.get("lines") != "ubuntu":
            continue
        pockets, newest = set(entry["pockets"]), {}
        for row in dicts(said.get(entry["sources"][2])):
            published, given = row.get("published"), row.get("pockets")
            if (row.get("names_cve") is not False or not isinstance(published, (int, float))
                    or not all(text(row.get(key)) for key in ("release", "package", "version", "notice"))
                    or isinstance(given, list) and not pockets & {p for p in given if isinstance(p, str)}):
                continue
            key = distribution, row["release"], row["package"]
            if key not in newest or newest[key][0] < published:
                newest[key] = (published, row["version"], row["notice"])
        found |= {key: (version, notice) for key, (_, version, notice) in newest.items()}
    return found


def per_source(read):
    """A distribution read Source by Source (each Source's facts alone)."""
    def lines_of(said, entry, reads, hours):
        for source in entry["sources"]:
            if source in said:
                yield from read(said[source], entry["states"])
    return lines_of


LINES = {"redhat": per_source(redhat), "suse": per_source(suse), "ubuntu": ubuntu, "debian": per_source(debian),
         "alpine": per_source(alpine), "arch": per_source(arch)}
SOURCES = {"ubuntu": 3}  # a distribution read across its Sources names that many, in their order


def lines(said, entry, reads, hours):
    """The rows a distribution's Sources give, those of an unexpected shape left out: never raises."""
    found = []
    if entry.get("lines") not in LINES:
        return found  # a distribution not read yet
    try:
        for row in LINES[entry["lines"]](said, entry, reads, hours):
            if all(isinstance(value, str) for value in row[:4]):
                found.append(row)
    except (AttributeError, TypeError, KeyError, ValueError):
        pass  # a shape the reader never gives: what was read before it stands
    return found


def of_cve(said, table, today, reads=None, hours=24):
    """{(distribution, release, package, state, version)} of one CVE: the releases in the table that have not ended,
    a versioned fix outranking another state of the same release and package, then the binaries with no source
    package listed together. `reads`: {a Source: when its answer on the CVE was last read}."""
    rows = set()
    for distribution, entry in table.items():
        shown = {release: end for release, _, end in entry["releases"]}
        found = [row for row in lines(said, entry, reads or {}, hours)
                 if row[0] in shown and (not shown[row[0]] or shown[row[0]] > today)
                 and (row[2] != FIXED or row[3])]  # a fix shows with its version; a fix with none gives no row
        fixed = {(release, package) for release, package, state, version, _ in found if state == FIXED and version}
        found = [row for row in found if row[2] == FIXED and row[3] or row[:2] not in fixed]
        listed = {}
        for release, package, state, version, together in found:
            if together:
                listed.setdefault((release, state, version), set()).add(package)
            else:
                rows.add((distribution, release, package, state, version))
        rows |= {(distribution, release, ", ".join(sorted(packages)), state, version)
                 for (release, state, version), packages in listed.items()}
    return rows


def rows(found, table, today, reads=None, hours=24):
    """The site's rows of an Incident: {a CVE: {a Source: its facts}} in the document's order to one row per release,
    package, state and version, with the CVEs it holds for and the distribution's page of the first of them. `today`:
    an ISO day; a release whose end is that day or before shows no row. `reads`: {a CVE: {a Source: when its answer
    was last read}}; `hours`: how long after a notice a read of the file makes the notice's line give way. A fixed row
    with a later update (`later`) carries it as {"version", "notice"} under `later`, a key only such a row has; it is
    part of what a row shows, so CVEs that differ in it are two rows."""
    order = {(distribution, release[0]): (i, j) for i, (distribution, entry) in enumerate(table.items())
             for j, release in enumerate(entry["releases"])}
    labels = {(distribution, release): label for distribution, entry in table.items()
              for release, label, _ in entry["releases"]}
    made = {}
    for cve, said in found.items():
        if not isinstance(said, dict):
            continue
        updates = later(said, table)
        for key in of_cve(said, table, today, (reads or {}).get(cve) or {}, hours):
            distribution, release, package, state, version = key
            update = updates.get(key[:3], ()) if state == FIXED else ()  # () sorts with a filled one, None would not
            if update and update[0] == version:  # the row shows that version already: nothing later to tell
                update = ()
            made.setdefault(key + (update,), {
                "distro": distribution, "label": labels[distribution, release], "package": package, "state": state,
                "version": version, "cves": [], "url": table[distribution]["page"].format(cve=cve)}
                | ({"later": {"version": update[0], "notice": update[1]}} if update else {}))["cves"].append(cve)
    return [row for key, row in sorted(made.items(), key=lambda item: (order[item[0][:2]], item[0][2:]))]


def credits(shown, table):
    """The credit line's entries, of the distributions that have a row, in the table's order."""
    have = {row["distro"] for row in shown}
    return [dict(entry["credit"]) for distribution, entry in table.items() if distribution in have]


def checked(table):
    """The table as written by hand, refused whole when any part is of the wrong shape."""
    if not isinstance(table, dict) or not table:
        raise TableError("not a table of distributions")
    for name, entry in table.items():
        def wrong(why):
            return TableError(f"{name}: {why}")
        if not isinstance(entry, dict):
            raise wrong("not a table")
        if not isinstance(entry.get("sources"), list) or not all(isinstance(s, str) for s in entry["sources"]):
            raise wrong("sources: not a list of Source names")
        if entry.get("lines") is not None and entry["lines"] not in LINES:
            raise wrong(f"lines: {entry['lines']!r} is none of {', '.join(LINES)}")
        if entry.get("lines") in SOURCES and len(entry["sources"]) != SOURCES[entry["lines"]]:
            raise wrong(f"sources: {entry['lines']} reads {SOURCES[entry['lines']]} Sources, in their order")
        if entry.get("lines") == "ubuntu" and not (isinstance(entry.get("pockets"), list)
                                               and all(isinstance(p, str) for p in entry["pockets"])):
            raise wrong("pockets: not a list of the pockets shown")
        if not isinstance(entry.get("page"), str) or "{cve}" not in entry["page"]:
            raise wrong("page: not an address with {cve}")
        try:  # here, not at a write: a stray brace would stop the Processor's loop
            entry["page"].format(cve="CVE-2026-0001")
        except (KeyError, IndexError, ValueError):
            raise wrong("page: braces other than {cve}") from None
        states = entry.get("states", {})
        if not isinstance(states, dict) or not all(isinstance(k, str) and v in STATES for k, v in states.items()):
            raise wrong(f"states: not a map of a given state to one of {', '.join(STATES)}")
        releases = entry.get("releases")
        if not isinstance(releases, list) or not releases:
            raise wrong("releases: not a list")
        for release in releases:
            if not (isinstance(release, list) and len(release) == 3 and all(isinstance(v, str) for v in release)):
                raise wrong(f"releases: {release!r} is not [release, label, end]")
            if release[2]:  # compared as text with the day: only this one form compares right
                try:
                    if not DAY.fullmatch(release[2]):
                        raise ValueError
                    datetime.date.fromisoformat(release[2])
                except ValueError:
                    raise wrong(f"releases: {release[2]!r} is not a day (YYYY-MM-DD)") from None
        credit = entry.get("credit")
        if not isinstance(credit, dict) or set(credit) != set(CREDIT) or not all(isinstance(v, str) for v in credit.values()):
            raise wrong(f"credit: not {', '.join(CREDIT)}")
        entry.setdefault("states", {})
    return table


def load(path):
    try:
        return checked(json.loads(path.read_text("utf-8")))
    except (OSError, json.JSONDecodeError) as error:
        raise TableError(f"{path}: {error}") from None
