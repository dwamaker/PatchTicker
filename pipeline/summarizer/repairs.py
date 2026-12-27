"""CVE ids out of the titles, a coined flaw name into them, a group's conditions cut to its own CVEs, a group's fixed
version on its Lead CVE's line, the attacks' source, the severity read from an official notice. Pure."""

import html
import re

from pipeline import document
from pipeline.summarizer import attacks, due, soft
from pipeline.inputs import CVE_ID, SOURCE_RE, mention_kinds
from pipeline.settings import WORDS
from pipeline.summarizer.checks import VERSION_RE, input_cves, lost_fixes
from pipeline.summarizer.numbers import ko_numbers, numbers


# The flaw's own name in a title is added here, never asked for by a prompt line. The model's own closing brackets
# stay. A name-looking word: ...2Shell, ...4Shell, ...Bleed, ...door and the like, or a coinage with a capital inside
# (regreSSHion). Never a word a title writes as code, after ":", "." or "->": oss-security titles name functions
# ("DecLibRecon:createSubPicRefBufs", two posts of CVE-2026-124308).
NAME_WORD = re.compile(r"(?<![:.>])\b[\w-]*(?:[24][Ss]hell|SHELL|Bleed|bleed|SSHole|sshole|door|Gate|Hole)\b"
                       r"|(?<![:.>])\b[a-z]+[A-Z]\w*\b")
NOT_A_NAME = {"backdoor"}  # a kind of flaw that many titles carry, not one flaw's name


def trusted_names(mentions, sheet_names=(), *, titles):
    """A name the input's fact sheet gives from `sheet_hosts` or more source hosts (the request's own input: the batch
    path keeps it), then the name-looking words that `titles` or more of the Incident's Mention titles carry letter
    for letter (`coined_name_titles`, two by default). Repos and CVE records do not count."""
    names = list(sheet_names)
    told = [m.title or "" for m in mentions if m.kind not in ("repo", "cve_record")]
    words = sorted({w for t in told for w in NAME_WORD.findall(t)})
    return names + [w for w in words if w.lower() not in NOT_A_NAME and sum(w in t for t in told) >= titles
                    and w.lower() not in {n.lower() for n in names}]


def name_titles(summary, names):
    """" (Name, ...)" at the end of the Korean and the English title when it holds none of the trusted names anywhere
    (inside a bracket of its own counts): a title that shows one name gets no second bracket (N-able's "(Able2Shell)"
    became "(Able2Shell) (4EverAble2Shell)"). A closing bracket the model wrote stays before it: "... (SSRF) (Name)".
    The Easy title is left alone: five plain words for a reader who never heard of the product, where a coined name says
    nothing."""
    for lang in ("ko", "en"):
        title = summary[lang]["title"]
        if names and not any(n.lower() in title.lower() for n in names):
            summary[lang]["title"] = f"{title.rstrip()} ({', '.join(names)})"


def merge_conditions(conditions, easy, own):
    """One entry per condition sentence: the same text for several CVE lists becomes one entry with the CVEs of all of
    them, in the Incident's order, or none when together they are every CVE. conditions, easy: per_cve entries ((ids,
    text) or None), easy paired by index (or [] unpaired); the Easy twin follows its condition."""
    out, twins, at = [], [], {}
    for n, entry in enumerate(conditions):
        twin = easy[n] if easy else None
        if entry and entry[1] in at:
            k = at[entry[1]]
            ids = [] if not out[k][0] or not entry[0] else [c for c in own if c in out[k][0] or c in entry[0]]
            ids = [] if len(ids) == len(own) else ids
            out[k] = (ids, entry[1])
            if easy and twins[k]:
                twins[k] = (ids, twins[k][1])
            continue
        if entry:
            at[entry[1]] = len(out)
        out.append(entry)
        twins.append(twin)
    return out, (twins if easy else [])


def lead_fixed(summary, input_text):
    """A group's `fixed` is its Lead CVE's fix (the feed's "Fixed", the product pages, /api/check's fixed, the Easy action
    when there is no list): when the reply's `fixed` is on a release line the Lead CVE's record does not name, the first
    `fixes` entry on a line it names takes its place (Java4Shell: "8u513-perf", a line CVE-2026-114938 does not touch,
    where its own first fix is 17.0.21.1). Left alone when the record names no line of any entry."""
    own = input_cves(input_text)
    record = re.search(rf"^CVE record {re.escape(own[0])}:\n(.*)$", input_text, re.M) if len(own) > 1 else None
    if not record or not summary["fixes"] or not summary["fixed"]:
        return
    # A release train written per CVE (Cyberwatch CVE-2026-153067, 15.7.0 to 16.3.0, every entry "for" one product
    # with its CVE ids) is one line, so fixed is its highest, which fixes them all (summary.txt's group rule); read as
    # lines, 16.0.1 took the place of the model's 16.3.0.
    versions = [str(f.get("version") or "").strip() for f in summary["fixes"]]
    products = {CVE_ID.sub("", str(f.get("for") or "")).strip(" ,()").lower() for f in summary["fixes"]}
    if (all(CVE_ID.search(str(f.get("for") or "")) for f in summary["fixes"]) and len(products) == 1
            and all(re.fullmatch(r"\d+(?:\.\d+)+", v) for v in versions)):
        summary["fixed"] = max(versions, key=lambda v: [int(n) for n in v.split(".")])
        return
    lines = {tuple(v.split(".")[:2]) for v in VERSION_RE.findall(record[1])}

    def line(version):
        found = VERSION_RE.search(str(version))
        return tuple(found[0].split(".")[:2]) if found else None
    if line(summary["fixed"]) in lines:
        return
    pick = next((f["version"] for f in summary["fixes"] if line(f.get("version")) in lines), None)
    if pick:
        summary["fixed"] = pick

ANY_CVE = re.compile(CVE_ID.pattern, re.I)
CONDITION_IDS = re.compile(r"\s*(CVE-\d{4}-\d{4,}(?:\s*(?:,|/|&|、|\band\b|및)\s*CVE-\d{4}-\d{4,})*)\s*[:：]\s*", re.I)


def per_cve(condition, own):
    """A group's condition as (ids, text), its leading CVE ids ("CVE-A, CVE-B: text") cut to the Incident's own (own: the
    Incident line's ids, in order; exact ids, never a substring); ids [] when it holds for every CVE. None when it names
    none of them, or any other CVE anywhere: kept, it would read as holding for every CVE of this Incident."""
    found = CONDITION_IDS.match(condition)
    named = {c.upper() for c in ANY_CVE.findall(found[1])} if found else set()
    ids, text = [c for c in own if c in named], condition[found.end():].strip() if found else condition
    if found and not ids or not text or {c.upper() for c in ANY_CVE.findall(text)} - set(own):
        return None
    return [] if len(ids) == len(own) else ids, text


# The id may carry a Korean particle ("CVE-2026-53819의"): no word boundary after it, only no further digit.
CVE_IN_TITLE = re.compile(r"\s*[(\[]?\bCVE-\d{4}-\d{4,}(?!\d)[)\]]?", re.I)
CVE_BRACKET = re.compile(r"\s*[(\[]([^()\[\]]*\bCVE-\d{4}-\d{4,}(?!\d)[^()\[\]]*)[)\]]", re.I)
# Words that mean nothing once the id beside them is gone ("(CVE-2025-15711 기준)", "(CVE-2026-122302 and others)").
TITLE_FILLER = {"기준", "외", "등", "관련", "포함", "and", "others", "other", "etc", "lead", "based", "on", "more", "plus",
                "related", "including", "see"}
# Words that point at the id and dangle at the rest's end without it (OpenClaw CVE-2026-150227: "(incomplete fix of
# CVE-2026-53819)" kept "(incomplete fix of)").
TITLE_TAIL = {"of", "for", "in", "to", "from", "the", "with", "by", "a", "an", "via", "against", "after"}
# The Korean particle the id leaves at the rest's start ("(CVE-2026-53819의 불완전 수정)").
TITLE_PARTICLE = {"의", "에", "에서", "와", "과", "로", "으로"}


def strip_title_ids(title):
    """A title without its CVE ids: a bracket that held one keeps only its meaningful rest ("(regreSSHion,
    CVE-2024-6387)" -> "(regreSSHion)") or goes whole; stripping the id alone left "기준)"."""
    def rest(m):
        words = [w for w in re.split(r"[\s,;/·]+", CVE_IN_TITLE.sub(" ", m[1])) if w.strip(".") and w.strip(".").lower() not in TITLE_FILLER]
        while words and words[-1].lower() in TITLE_TAIL:
            words.pop()
        while words and words[0] in TITLE_PARTICLE:
            words.pop(0)
        return f" ({' '.join(words)})" if words else ""
    return " ".join(CVE_IN_TITLE.sub("", CVE_BRACKET.sub(rest, title)).split())
# UNSAFE and SHELL in web/board.mjs (kept equal by a test). SHELL_CHAIN: what chains, redirects or escapes a second
# command (; & | backticks $ newlines < > quotes, \ as in $'\x3b'), a URL to install from, or a subcommand that runs code.
SHELL_CHAIN = re.compile(r"""[;&|`<>\r\n$'"\\]|:\/\/|\s(run|exec|dlx|apply)\s""")
# A value the Board shows with a Copy button when SHELL_CHAIN finds nothing in it.
SHELL_COMMAND = re.compile(r"^(sudo\s+)?(apt|apt-get|apk|yum|dnf|zypper|pacman|opkg|brew|port|snap|flatpak|winget|choco|npm|pnpm|yarn|pip3?|pipx|gem|cargo|go|composer|docker|podman|kubectl|helm|systemctl|service|rc-service|launchctl)\s")


def severity(input_text):
    """{"severity": critical|high|medium|low, "severity_source": URL} from the first page of the input that is an
    official advisory in its Mentions list and states one under its own label (`due.severity_word`, one rule with the
    order), else {}. Read by code, never asked of the model: a write-up's, news page's, discussion's or CVE record's
    text and every Mention title never count."""
    kinds = mention_kinds(input_text)
    for block in SOURCE_RE.finditer(input_text):
        if block[1] and kinds.get(block[1]) == "advisory" and (word := due.severity_word(block[3])):
            return {"severity": word, "severity_source": block[1]}
    return {}


def stated_severity(summary, asked):
    """The official advisory's own severity word put on `summary`: a provisional level while no CVSS score exists. An
    advisory page that failed to load this time never takes its level down (the same): the stored severity stays while
    its source is still one of the Incident's advisory Mentions and the new input holds no text of that page."""
    summary.update(severity(asked.text))
    stored = asked.stored or {}
    source = stored.get("severity_source")
    if ("severity" not in summary and source and not re.search(rf"^Text of {re.escape(source)}[ :]", asked.text, re.M)
            and any(m.url == source and m.kind == "advisory" for m in asked.mentions)):
        summary["severity"], summary["severity_source"] = stored.get("severity"), source


def korean_wording(summary):
    """Each word of `soft.KO_FORBIDDEN` in the Korean text replaced by the word the list gives (벤더 → 제조사), with no retry:
    a refusal for 벤더 alone had the whole Summary written again, and the rewrite lost what the draft had right
    (CVE-2026-149101). "라인으로" becomes "계열로" (the particle after a final ㄹ)."""
    def mend(text):
        for pattern, word, fix in soft.KO_FORBIDDEN:
            text = pattern.sub(lambda m: m.group()[::-1].replace(word[::-1], fix[::-1], 1)[::-1] if word in m.group()
                               else fix, text)  # "고정된 버전": the whole match
        return text.replace("계열으로", "계열로")
    ko = summary["ko"]
    for key, value in ko.items():
        if isinstance(value, str):
            ko[key] = mend(value)
        elif isinstance(value, list):
            ko[key] = [mend(v) if isinstance(v, str) else {**v, "text": mend(v["text"])} if isinstance(v, dict)
                       and isinstance(v.get("text"), str) else v for v in value]


UNTIL_FIXED_RE = re.compile(r"\buntil (?:it is |it's )?(?:patched|fixed)\b|고쳐질 때까지|패치될 때까지", re.I)


def wont_fix_opening(summary, input_text):
    """{lang: mitigation} for the replies "There is no fix yet." opens where a source says it will not be fixed
    (`soft.WONT_FIX_NOT_OPENED`; ESP32: the check fired on the last try only): that opening becomes "This will not be
    fixed.", the rest kept. {} when nothing is fixed is false, or when the mitigation waits for a fix or names an
    update (the retry's, which must take the line out)."""
    if summary["fixed"] or summary["fixes"] or soft.WONT_FIX_NOT_OPENED not in soft.wont_fix_mitigation(summary, input_text):
        return {}
    texts = {lang: summary[lang]["mitigation"] for lang in ("ko", "en")}
    # Nor beside a wait in other words (the Zoom post: "until it is patched").
    if any(soft.WAIT_RE.search(t) or soft.UPDATE_RE.search(t) or UNTIL_FIXED_RE.search(t) for t in texts.values()):
        return {}
    return {lang: soft.WONT_FIX_START[n] + texts[lang][len(soft.NOT_YET_START[n]):]
            for n, lang in enumerate(("ko", "en")) if texts[lang].startswith(soft.NOT_YET_START[n] + ".")}


def silent_opening(summary, input_text, said, rows=(), stored=None, bounds=()):
    """{lang: mitigation} for the replies "There is no fix yet." opens where no source says so (CVE-2026-109872): with no
    version and an input holding none of `said` (`fix_absent_words`, any case) nor a will-not-be-fixed word, that
    opening becomes the line for a silent input, the rest of the mitigation kept. {} when any of that fails, or when
    the swapped reply is one the no-source check refuses (the silent line beside a version named as the fix). Not
    either when a record's bound names a first fixed version ("<1.2.3", `bounds`), nor when code adds a fix after the
    checks: a page sheets' trusted fix row (`rows`, the union's), or a stored fix the input still gives (`stored`:
    `checks.carry_lost`)."""
    if (summary["fixed"] or summary["fixes"] or rows or any(re.search(r"<(?!=)", bound) for bound in bounds)
            or soft.wont_fix_words(input_text)
            or any(word.lower() in input_text.lower() for word in said)
            or lost_fixes(stored, list(bounds), summary, input_text)):
        return {}
    swapped = {lang: soft.NO_SOURCE_START[n] + summary[lang]["mitigation"][len(soft.NOT_YET_START[n]):]
               for n, lang in enumerate(("ko", "en")) if summary[lang]["mitigation"].startswith(soft.NOT_YET_START[n] + ".")}
    trial = {**summary, **{lang: {**summary[lang], "mitigation": text} for lang, text in swapped.items()}}
    return swapped if swapped and not soft.no_source_names(trial, input_text) else {}


FIRST_SENTENCE = re.compile(r"[^.!?]*[.!?](?:\s+|$)")


def paired_opening(summary):
    """{lang: mitigation} where one language's mitigation opens with a fixed no-fix line and the other's first sentence
    says no fix in words of its own: that sentence becomes the line's pair. "There is no fix yet" wins over the silent
    line, which `silent_opening` has already put wherever the input does not bear the first. A first sentence that is
    an instruction, names a version, or says the flaw will not be fixed is left."""
    for pair in (soft.NOT_YET_START, soft.NO_SOURCE_START):
        has = [summary[lang]["mitigation"].startswith(pair[n] + ".") for n, lang in enumerate(("ko", "en"))]
        if any(has) and not all(has):
            n = has.index(False)
            lang = ("ko", "en")[n]
            text = summary[lang]["mitigation"]
            first = FIRST_SENTENCE.match(text)
            if (first and not re.search(r"\d|고쳐지지 않|will not be fixed", first.group(), re.I)
                    and (soft.NO_FIX_RE.search(first.group()) or soft.NO_SOURCE_FIX_RE.search(first.group()))):
                rest = text[first.end():]  # CVE-2026-83804: the pair was the second sentence already
                return {lang: rest if rest.startswith(pair[n] + ".") else (pair[n] + ". " + rest).strip()}
            return {}
    return {}


def fixed_opening(summary):
    """{lang: mitigation} where the reply names a fixed version of its own and its mitigation still opens with "No source
    names a fixed version yet." (PAN-OS CVE-2026-0342: the third try, flagged by `soft.fixed_beside_none`, stored
    beside its own six fixes): that sentence is dropped, the rest kept. {} when the reply names no fix or nothing
    would be left."""
    if not (summary["fixed"] or summary["fixes"]):
        return {}
    dropped = {lang: summary[lang]["mitigation"].strip()[len(soft.NO_SOURCE_START[n]) + 1:].strip()
               for n, lang in enumerate(("ko", "en"))
               if summary[lang]["mitigation"].strip().startswith(soft.NO_SOURCE_START[n] + ".")}
    return dropped if all(dropped.values()) else {}


def apply(summary, raw, asked, rules):
    """The reply's repairs after its hard checks up to the lead, on `summary` in place. `raw`: the reply's data as it
    came; `rules`: the settings' numbers. True when the reply's stopgap is not in the sources letter for letter (a
    repair emptied it)."""
    input_text, urls = asked.text, asked.urls
    words = {"denial": rules["attack_denial_words"], "hedge": rules["attack_hedge_words"]}
    known = numbers(input_text)
    # A group's condition names the CVEs it holds for; one CVE is parsed as before.
    own = input_cves(input_text)
    # Partly fixed is a group's, beside a stated fix. vLLM CVE-2026-151506: so is one whose mitigation says one of its
    # CVEs has no fix. A per-CVE fixes list giving every CVE its own entry fixes them all, whatever the reply says,
    # unless its mitigation names one with no fix.
    named = {c for f in summary["fixes"] if isinstance(f, dict) for c in CVE_ID.findall(str(f.get("for") or ""))}
    trained = bool(summary["fixes"]) and all(isinstance(f, dict) and CVE_ID.search(str(f.get("for") or ""))
                                             for f in summary["fixes"]) and set(own) <= named
    summary["partly_fixed"] = bool(len(own) > 1 and document.fix_stated(summary)
                                   and (summary.get("partly_fixed") and not trained or soft.unfixed_member(summary, own)
                                        or soft.advisory_unfixed(summary, own, input_text)))
    for fields in (summary["ko"], summary["en"]) if len(own) > 1 else ():
        conditions = [per_cve(c, own) for c in fields["conditions"]]
        easy = [per_cve(c, own) for c in fields["easy_conditions"]]
        # The Easy entry takes its twin's ids (the easy rules ban ids, so the model may leave them out, and the Easy
        # view would then read it as holding for every CVE); unpaired, the page falls back to the conditions.
        easy = [c and e and (c[0], e[1]) for c, e in zip(conditions, easy)] if len(easy) == len(conditions) else []
        conditions, easy = merge_conditions(conditions, easy, own)
        fields["conditions"], fields["easy_conditions"] = ([f"{', '.join(ids)}: {text}" if ids else text
                                                            for ids, text in filter(None, entries)]
                                                           for entries in (conditions, easy))
    # Reported attacks need the input source that reports them; without one the flag is dropped, never the Summary.
    news = tuple(m.url for m in asked.mentions if m.news)
    trusted_text, reporters = attacks.trusted(input_text, news)
    kinds = mention_kinds(input_text)
    # Whose own notice counts (vendor_notice): the record's Products line and the reply's own product names.
    listed = re.search(r"^Products: (.*)$", input_text, re.M)
    vendors = [*(listed[1].split(", ") if listed and listed[1] != "unknown" else []), *summary.get("products", [])]
    finders = asked.finders
    sourced = summary["exploited"] and summary["exploited_source"] in urls and summary["exploited_source"] in reporters
    if sourced and attacks.attacks_evidenced(summary, kinds.get(summary["exploited_source"]), **words):
        # A news or curator source gives way to a first-hand page that reports the attacks itself (Rootways: a newsletter
        # issue titled about Optimizely read on the Board as if it were about Optimizely).
        if kinds.get(summary["exploited_source"]) not in ("advisory", "cve_record") and (
                first := attacks.first_hand_reports(input_text, finders, vendors, news, **words)):
            summary["exploited_source"] = first[0]
    elif summary["exploited"] and (stated := attacks.input_reports_attacks(input_text, summary["exploited_source"],
                                                                         reporters, finders, vendors, news, **words)):
        # A reporter in the input says so in plain words: no review draw decides it, and the recheck leaves it.
        summary["exploited_source"], summary["exploited_input"] = stated, True
    elif not sourced:
        summary["exploited"], summary["exploited_source"] = False, ""
    else:
        summary["exploited_unconfirmed"] = True
    # The attacked CVEs of a group, each one of the Incident's own by exact id; none once exploited is dropped. A
    # Summary from before has none, which reads as [] (the readers' default).
    named = raw.get("exploited_cves")
    attacked = [c for c in dict.fromkeys(c for c in named if isinstance(c, str)) if c in own] \
        if summary["exploited"] and isinstance(named, list) else []
    summary["exploited_cves"] = attacked  # never the reply's own list unchecked
    if soft.BARE_CALL.fullmatch(summary["stopgap"].strip()):  # no setting: emptied, never asked about
        summary["stopgap"] = ""
    not_found = summary["stopgap"] not in trusted_text  # "" always stands in it
    for key in ("command", "stopgap"):
        # A visitor may paste it into a shell: one invocation, from a trusted source. A stopgap setting is shown
        # without a Copy button, and its; & < > belong to the config syntax.
        shell = key == "command" or SHELL_COMMAND.search(summary[key].strip())
        if summary[key] not in trusted_text or shell and SHELL_CHAIN.search(summary[key]):
            summary[key] = ""
    # The whole path, not the start of a longer one ("/etc/ssh/sshd_config" inside "/etc/ssh/sshd_config.d/x.conf").
    if summary["stopgap_file"] and not re.search(re.escape(summary["stopgap_file"]) + r"(?![\w./-])", input_text):
        summary["stopgap_file"] = ""
    # A Korean line for a Mention title is only a convenience: a bad one is dropped, never the Summary.
    summary["titles_ko"] = [t for t in summary["titles_ko"]
                            if t["url"] in urls and t["title"] and ko_numbers(t["title"]) <= known]
    # The prompt says no CVE ID in a title, but the model still adds one now and then; the row shows it above.
    # Names come from CNA product names, some with HTML entities ("&#8211;", 11-11); the body may explain one on purpose.
    for lang in ("ko", "en"):
        for key in ("title", "easy_title"):
            summary[lang][key] = html.unescape(strip_title_ids(summary[lang][key]))
        summary[lang]["names"] = [html.unescape(n) for n in summary[lang]["names"]]
    summary["products"] = [html.unescape(p) for p in summary["products"]]
    lead_fixed(summary, input_text)
    said = rules.get("fix_absent_words", WORDS["fix_absent_words"])
    for lang, text in silent_opening(summary, input_text, said, asked.rows, asked.stored, asked.bounds).items():
        summary[lang]["mitigation"] = text
    korean_wording(summary)
    for lang, text in wont_fix_opening(summary, input_text).items():
        summary[lang]["mitigation"] = text
    for lang, text in paired_opening(summary).items():
        summary[lang]["mitigation"] = text
    for lang, text in fixed_opening(summary).items():
        summary[lang]["mitigation"] = text
    # The fixed will-not-be-fixed mitigation in both languages brings the fixed Easy text; code writes it, no retry.
    # Repairs are not logged one by one.
    if all(summary[lang]["mitigation"].strip() == soft.WONT_FIX_MITIGATION[lang] for lang in ("ko", "en")):
        for lang in ("ko", "en"):
            summary[lang]["easy_action"] = soft.WONT_FIX_EASY[lang]
    stated_severity(summary, asked)
    name_titles(summary, trusted_names(asked.mentions, asked.names, titles=rules["coined_name_titles"]))
    stored = asked.stored or {}
    if not summary["exploited"] and stored.get("exploited") is True and stored.get("exploited_source"):
        summary["exploited_disputed"] = True
    return not_found


def settle(summary, stored=None, verdict=None, earlier=None):
    stored = stored or {}
    attacks.settle_attacks(summary, summary.pop("attacks_happened", verdict), stored)
    if not summary.get("event_date") and stored.get("event_date"):  # a different day replaces it
        summary["event_date"] = stored["event_date"]
    if soft.easy_action_mismatch(summary):
        pair = {lang: ((earlier or {}).get(lang) or {}).get("easy_action", "") for lang in ("ko", "en")}
        trial = {**summary, **{lang: {**summary[lang], "easy_action": pair[lang]} for lang in ("ko", "en")}}
        fits = all(pair.values()) and not soft.easy_action_mismatch(trial)
        for lang in ("ko", "en"):
            summary[lang]["easy_action"] = pair[lang] if fits else ""
    summary.pop("fixed_package", None)  # read by the check above only, never stored
    return summary
