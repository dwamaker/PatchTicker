"""The mechanical step before a Summary is written: the text of `inputs.summary` in, the prepared text out (`text`). Its
records and pages are cleaned (`cleaned`), then a version table made of the sources' structured fields (`versions`)
stands before the sources, their pages cut (`cutting`). The table is read from the cleaned text, before the cut. Pure;
the records and pages are untrusted data: quoted, never followed."""

import json
import re
from types import SimpleNamespace

from pipeline import inputs, records
from pipeline.summarizer import cutting, versions

VERSIONS_HEAD = ("Versions by the sources' structured fields, listed by a program (\"none in the fields\" does not mean that there"
                 " is no fix; quoted sentences are not read by it and count where they are more exact):")
SOURCES_HEAD = f"The sources (\"{cutting.MARK}\": text left out):"


def text(given, numbers):
    """The prepared text of a Summary's input, or `given` itself, unchanged, where it is no such input. A malformed record
    (a product that is a number, a `versions` that is no list) raises whatever error it meets, of any type: the caller
    catches it, logs its type and the Incident's address, and sends the input as it came. A record that is no JSON object
    raises nothing: it stays as it came and the rest is prepared. `numbers`: the settings' numbers, for a round-up's
    focus (`inputs.focused`)."""
    if not given.startswith("Incident: ") or "Mentions:" not in given.split("\n"):
        return given
    return laid_out(read(cleaned(given, numbers)))


def laid_out(found):
    """The version table, then the sources with their pages cut (`found`: what `read` gives)."""
    lines = list(found["lines"])
    for page in found["pages"]:
        lines[page["line"]] = cutting.cut_page(page["url"], page["text"])[0]
    table = versions.render(versions.table(found["cves"], found["records"], found["others"], found["pages"], found["not_shown"]))
    return "\n\n".join([f"{VERSIONS_HEAD}\n{table}"] * bool(table) + [f"{SOURCES_HEAD}\n" + "\n".join(lines)])


# ---- the cleaning

BLOCK = re.compile(r"^(?:Text of (\S+)(.*)|CVE record (CVE-\d{4}-\d{4,})):$")
INLINE_URL = re.compile(r"(?<=\w)[ \t]+(https?://[^\s()\[\]\"]+)[ \t]+(?=\w)")
SPLIT_WORD = re.compile(r"\b(\w+) (https?://\S+)\s+([a-z]\w*)\s+\2")
SENTENCE_END = re.compile(r"\n|[.;](?=\s|\Z)")


def unsplit(text):
    """A link that splits a sentence ("Apply" written "A <url> pply <url>", "inspect <url> all traffic") moved to the
    end of its sentence, the words joined again. The sentence ends at a line's end or a stop before a space, never at a
    version's dot ("for v1.2.3 details.")."""
    text = SPLIT_WORD.sub(r"\1\3 \2", text)
    start = first = last = 0  # where to look on; from `first` to `last` stand the links moved to this sentence's end
    while m := INLINE_URL.search(text, start):
        start = m.start()
        if m.end() > first:  # a new sentence: its end is looked for once, not for every link in it
            end = SENTENCE_END.search(text, m.end())
            first = last = end.start() if end else len(text)
        elif text[first - 1] in ".;":  # "that..": the links moved behind this stop made it an end too
            first = last = first - 1
        text = text[:start] + " " + text[m.end():last] + f" ({m[1]})" + text[last:]
        first -= m.end() - start - 1
        last += len(m[1]) + 3 - (m.end() - start - 1)
    return text


def clean_record(parsed):
    """A record block's fields as `records.fields` writes them now: no supportingMedia nor cpes, readable solutions; its
    split links mended."""
    score = {"cvss": parsed["cvss"], "vector": parsed.get("vector") or ""} if "cvss" in parsed else None
    out = json.loads(records.fields({"containers": {"cna": parsed}}, score))
    out |= {k: parsed[k] for k in ("page_cvss", "page_cvss_by") if k in parsed}
    for item in (i for key in ("descriptions", "solutions", "workarounds") for i in out.get(key) or []):
        if isinstance(item, dict) and isinstance(item.get("value"), str):
            item["value"] = unsplit(item["value"])
    return out


def own_cves(given):
    """The Incident's own CVE IDs, from the input's first line, in its order."""
    return list(dict.fromkeys(inputs.CVE_ID.findall(given.split("\n", 1)[0])))


def parse(given):
    """The input as items in order: ("page" or "record", head line, url or CVE, body), and ("line", text, its section:
    "head", "mentions", "sheet", "others" or, after a block, "blocks")."""
    items, lines, section, i = [], given.split("\n"), "head", 0
    while i < len(lines):
        m = BLOCK.match(lines[i])
        if m and i + 1 < len(lines):
            items.append(("page", lines[i], m[1], lines[i + 1]) if m[1] else ("record", lines[i], m[3], lines[i + 1]))
            section, i = "blocks", i + 2
            continue
        section = ("mentions" if lines[i] == "Mentions:" else "sheet" if lines[i].startswith("Fact sheet")
                   else "others" if lines[i] == inputs.OTHERS_HEAD else section)
        items.append(("line", lines[i], section))
        i += 1
    return items


def cleaned(given, numbers):
    """The input's text as `clean_items` cleans it."""
    return joined(clean_items(given, numbers)[0])


def joined(items):
    """The text of an input's items."""
    return "\n".join(line for item in items for line in (item[1:2] if item[0] == "line" else (item[1], item[3])))


def clean_items(given, numbers):
    """(the items of `parse`, cleaned; the fields of each record that is a JSON object, by its CVE; the products): the
    records as `clean_record` writes them, the products only the records' unaffected entries name taken off the Products
    line, and each round-up focused on the Incident, or left out when it names nothing of it."""
    kinds, items = inputs.mention_kinds(given), parse(given)
    head = dict(line.split(": ", 1) for kind, line, *_ in items[:12] if kind == "line" and ": " in line)
    written, fields, unaffected, affected = {}, {}, set(), set()
    for n, item in enumerate(items):
        if item[0] != "record":
            continue
        try:
            parsed = json.loads(item[3])
        except ValueError:
            continue  # no JSON: kept as it came
        if not isinstance(parsed, dict):
            continue  # no JSON object: the same
        fields[item[2]] = clean_record(parsed)  # a malformed one raises
        written[n] = json.dumps(fields[item[2]], ensure_ascii=False)
        for a in parsed.get("affected") or []:
            if isinstance(a, dict) and a.get("product"):
                (unaffected if records.unaffected_only(a) else affected).add(" ".join(str(a["product"]).split()).lower())
    listed = [p for p in head.get("Products", "").split(", ") if p and p != "unknown"]
    gone = [p for p in listed if p.lower() in unaffected - affected]
    listed = [p for p in listed if p not in gone]
    facts, clean = SimpleNamespace(cves=own_cves(given), products=listed), []
    for n, item in enumerate(items):
        if item[0] == "record":
            clean.append((*item[:3], written.get(n, item[3])))
        elif item[0] == "page":
            body = item[3] if kinds.get(item[2]) != "curator" else inputs.focused(
                item[3], facts, numbers["page_chars"], numbers["page_opening_sentences"], numbers["page_neighbour_chars"],
                numbers["product_word_chars"], numbers["page_own_chars"], numbers["page_section_chars"], "curator")
            clean += [(*item[:3], body)] if body else []
        elif gone and item[2] == "head" and item[1].startswith("Products: "):
            clean.append(("line", f"Products: {', '.join(listed) or 'unknown'}", "head"))
        else:
            clean.append(item)
    return clean, fields, listed


# ---- the layout

HEAD = re.compile(r"^(?:Text of (\S+)( \(the Lead[^\n]*\))?|CVE record (CVE-\d{4}-\d{4,})):$")
OTHER = re.compile(r"^(CVE-\d{4}-\d{4,})(?: \((CVSS [^\n]*?)\))?: (.+)$")


def read(given):
    """{"lines", "cves": the Incident's own, in its order, "pages": [{url, line (the index of its text), text}],
    "records": {cve: the record's fields}, "others": {cve: {"text"}}, "not_shown": how many CVEs the input left out}."""
    lines, k, others_on = given.split("\n"), 0, False
    out = {"lines": lines, "cves": own_cves(given), "pages": [], "records": {}, "others": {}, "not_shown": 0}
    while k < len(lines):
        m = HEAD.match(lines[k])
        if m and k + 1 < len(lines):
            if m[1]:
                out["pages"].append({"url": m[1], "line": k + 1, "text": lines[k + 1]})
            else:
                try:
                    record = json.loads(lines[k + 1])
                except ValueError:
                    record = None
                if isinstance(record, dict):
                    out["records"][m[3]] = record
            k += 2
            continue
        others_on = others_on or lines[k] == inputs.OTHERS_HEAD
        if others_on and (o := OTHER.match(lines[k])):
            out["others"][o[1]] = {"text": o[3]}
        elif more := re.fullmatch(r"… and (\d+) more CVEs not shown", lines[k]):
            out["not_shown"] = int(more[1])
        k += 1
    return out
