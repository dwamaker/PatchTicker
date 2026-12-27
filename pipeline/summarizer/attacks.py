"""Whether a Summary's text reports attacks that were seen, which page of the input reports them first-hand, the vendor's
own notice, and how an unconfirmed or disputed flag is settled. Pure. News is told as the Pipeline tells it
(`Mention.news`): an address a news Source holds, or one on a host of the hand-kept list of news hosts."""

import re
from urllib.parse import urlsplit

from pipeline.inputs import SOURCE_RE, mention_kinds  # moved: the Publisher's reading reads by them too
from pipeline.records import SECOND_LEVEL  # one list for both
from pipeline.settings import NUMBERS


def trusted(input_text, news=()):
    """The text a command or stopgap may come from: the Lead's, the official advisories' and the CVE records'. And the
    URLs whose report of attacks counts: advisories, CVE records, curators and news (`news`: the addresses a news
    Source holds). Not a write-up, the Lead included: any HN poster's page can be the Lead."""
    blocks = list(SOURCE_RE.finditer(input_text))
    kinds = mention_kinds(input_text)
    text = "\n".join(b[3] for b in blocks if not b[1] or b[2] or kinds.get(b[1]) == "advisory")
    reporters = {url for url, kind in kinds.items() if kind in ("advisory", "cve_record", "curator") or url in news}
    return text, reporters


# Exploited only with a KEV CVE (the Board's own rule) or a Summary that reports that attacks were seen, whatever its
# source: the Incident's own advisory or CVE record counts too when it reports them (a vendor's PSIRT bulletin;
# Huatian's record citing Shadowserver), and never when it does not.
ATTACK_SEEN = re.compile(r"in the wild|zero-day|actively (?:exploited|attacked)|being exploited|used in (?:real )?attacks|in real attacks"
                         r"|(?:was|were|has been|have been|is being|are being) (?:exploited|abused|attacked|targeted)"
                         r"|attackers? (?:are|is|have|has|were|was)(?: been)? (?:already |now |actively )?"
                         r"(?:exploiting|abusing|using|targeting|breaching|hacking)"
                         r"|attackers? used|attack(?:s| attempts)? (?:are|were|have been|has been) (?:already |now )?"
                         r"(?:targeting|seen|observed|reported|exploiting|abusing|hitting|underway|ongoing)"
                         # The same attack lost its flag by wording alone between runs. Attacks as the subject
                         # ("Attacks exploiting this have breached MSPs"), never with a modal between or a forecast
                         # after.
                         r"|attacks? (?:exploiting|abusing|targeting|using|leveraging)\b(?:(?!\b(?:could|can|might|would|will|may)\b)[^.;]){0,80}?"
                         r"\b(?:have|has|had|are|were) (?:already |now )?(?!expected|anticipated|predicted|likely|possible|feared)"
                         r"(?:been \w+|\w+ed|\w+ing|hit|struck|underway|ongoing)\b"
                         r"|exploited in (?:[\w-]+,? ){0,3}attacks|under (?:active |ongoing )?attack|attack campaign"
                         # Huatian's record: "Exploitation evidence was first observed by the Shadowserver Foundation"
                         r"|exploitation (?:evidence )?(?:(?:was|has been|have been|is|were|had been) )?(?!not\b|never\b)(?:\w+ )?"
                         r"(?:seen|observed|reported|detected|confirmed)"
                         r"|(?:observed|seen|detected|reported|confirmed) (?:active |ongoing |limited )?exploitation", re.I)
# The Korean text's report of attacks that happened ("실제 공격 시도도 확인되었습니다", "악용 사례가 보고됐습니다"): the verb
# in a past, positive form, so "확인되지 않았습니다" and "악용될 수 있습니다" never match.
ATTACK_SEEN_KO = re.compile(r"(?:공격|악용|침해)[^.。!?]{0,20}?(?:확인되었|확인됐|관측되었|관측됐|보고되었|보고됐|발생했|이어지고 있|진행 중이)"
                            r"|(?:악용되고|공격받고|공격을 받고|노려지고) 있")
# Words just before a match that turn it into a denial ("no evidence it has been exploited in the wild", "has not observed
# exploitation") or a warning ("could be exploited in attacks", "could come under attack"); "may have been" stays a report.
DENIED = re.compile(r"\b(?:no|not|never|none|nor|without)\b|n't", re.I)
HEDGED = re.compile(r"\b(?:could|can|would|will|should|if|likely|expected|potential|possible)\b|\b(?:may|might)\b(?!\s+have\b)", re.I)


def before(text, start, n):
    """The last n words before start, within the same clause (a comma ends one)."""
    return " ".join(re.split(r"[.;:,\n]", text[:start])[-1].split()[-n:])


def attack_reported(text, denial=NUMBERS["attack_denial_words"][0], hedge=NUMBERS["attack_hedge_words"][0]):
    """Whether one ATTACK_SEEN or ACTIVE_EXPLOIT match stands: no denial in the `denial` words before it
    (`attack_denial_words`, ten by default) and no hedge in the `hedge` before it (`attack_hedge_words`, five)
    ("Although no patch exists, the flaw is being exploited" is a report: the comma ends the denial's clause); an
    ACTIVE_EXPLOIT match also not a researcher's own (active_exploit)."""
    stands = lambda m: not (DENIED.search(before(text, m.start(), denial))
                            or HEDGED.search(before(text, m.start(), hedge)))
    return (any(stands(m) for m in ATTACK_SEEN.finditer(text))
            or any(stands(m) and not active_demo(text, m) for m in ACTIVE_EXPLOIT.finditer(text)))


# The active past, someone exploited the flaw. A determiner after the verb, so "the exploited flaw" (an adjective)
# never counts; a period only inside a word ("Node.js"), so no match runs into the next sentence ("can be abused this
# way. A code injection vulnerability", CVE-2026-127109); never a researcher's own demonstration ("we exploited",
# "researchers exploited") or a hypothetical ("an attacker who successfully exploited this vulnerability could ..."),
# nor a sentence about a proof of concept, a demo or a lab.
ACTIVE_EXPLOIT = re.compile(r"\b(?:exploited|abused)\s+(?:the|a|an|this|that|these|those|its|their|one|two|three|several|multiple"
                            r"|both|unpatched|known)\s+(?:[\w'’-]+(?:\.[\w'’-]+)*\s+){0,4}?(?:vulnerabilit(?:y|ies)|flaws?|bugs?"
                            r"|weakness(?:es)?|zero-days?|0-days?|security holes?)\b", re.I)
RESEARCHER = re.compile(r"\b(?:we|i|us|our|researchers?|analysts?|pentesters?|testers?|team|who)\b", re.I)
DEMO = re.compile(r"\b(?:proof[- ]of[- ]concept|poc|demo\w*|lab|ctf|exercise|simulat\w*|test(?:ing)? environment)\b", re.I)


def active_demo(text, m):
    """Whether an ACTIVE_EXPLOIT match is a researcher's own or a hypothetical: one of RESEARCHER in the three words before
    the verb, or one of DEMO in its sentence."""
    start = max(text.rfind(c, 0, m.start()) for c in ".!?\n") + 1
    ends = [i for i in (text.find(c, m.end()) for c in ".!?\n") if i >= 0]
    return bool(RESEARCHER.search(before(text, m.start(), 3)) or DEMO.search(text[start:min(ends, default=len(text))]))


# The Korean counterpart of ACTIVE_EXPLOIT ("취약점을 악용해 일부 라우터에 악성 소프트웨어를 설치했습니다"): the flaw used, then a
# past act on the targets; or the flaw exploited, in the past. Not in a researcher's sentence ("연구진은 … 악용해 … 실행했습니다")
# nor in one that denies it after ("악용했다는 증거는 없습니다").
ACTIVE_KO = re.compile(r"(?:악용해|악용하여|악용해서|악용한 뒤)[^.。!?]{0,60}?(?:설치했|심었|감염시켰|침투했|장악했|탈취했|유포했|접근했|빼냈)"
                       r"|(?:취약점|결함|버그|제로데이)(?:을|를)\s*(?:이미\s*)?악용했")
RESEARCHER_KO = re.compile(r"연구진|연구원|연구자|연구팀|우리|개념 증명|PoC|시연|실험")
DENIED_KO = re.compile(r"없습|없었|없다|않았|않습|아닙|아니")


def attack_reported_ko(text):
    """Whether the Korean text reports attacks that happened: ATTACK_SEEN_KO, or ACTIVE_KO in a sentence with no
    researcher and no denial after it."""
    if ATTACK_SEEN_KO.search(text):
        return True
    for m in ACTIVE_KO.finditer(text):
        start = max(text.rfind(c, 0, m.start()) for c in ".。!?\n") + 1
        ends = [i for i in (text.find(c, m.end()) for c in ".。!?\n") if i >= 0]
        end = min(ends, default=len(text))
        if not (RESEARCHER_KO.search(text[start:end]) or DENIED_KO.search(text[m.end():end])):
            return True
    return False


# Malicious code already delivered to users through the product (11-17, Cursor: a tampered Claude Code extension on its
# marketplace): a malicious thing then how it reached users, or users who received it. A modal before the verb ("could be
# published", "can be delivered") is a warning or a proof of concept, not an attack; "may have received" is one.
DELIVERED = (re.compile(r"\b(?:malicious|tampered|trojani[sz]ed|backdoored|poisoned)\b(?P<between>[^.]{0,80}?)"
                        r"\b(?:placed|published|pushed|uploaded|planted|distributed|delivered|served|shipped)\b", re.I),
             re.compile(r"(?<!-)\b(?:received|installed|downloaded|pulled)\b(?P<between>[^.]{0,40}?)"  # not "co-installed"
                        r"\b(?:malware|malicious|tampered|trojani[sz]ed|backdoored)\b", re.I),
             # "Attackers pushed tampered copies": a past verb first, so "could push" (a warning) never matches
             re.compile(r"\b(?:placed|published|pushed|uploaded|planted|distributed|delivered|served|shipped)\b(?P<between>)"
                        r"[^.]{0,30}?\b(?:malicious|tampered|trojani[sz]ed|backdoored|poisoned)\b", re.I),
             # (SecurityWeek, Cursor): past "let"/"allowed" only, so "lets"/"allows" (how a flaw works) never match
             re.compile(r"\b(?:let|allowed|enabled) attackers? (?:to )?(?:place|publish|push|upload|plant|distribute|serve|ship|deliver)\b"
                        r"(?P<between>[^.]{0,60}?)\b(?:tampered|malicious|trojani[sz]ed|backdoored|poisoned|malware)\b", re.I),
             re.compile(r"\bsupply[- ]chain (?:attack|compromise)s?\b(?P<between>[^.;]{0,40}?)"
                        r"\b(?:hit|struck|affected|delivered|reached|infected|compromised)\b", re.I))
MODAL = re.compile(r"\b(?:could|can|might|would|will|may\s+(?:be|not))\b", re.I)
# How a flaw works, not a delivery: "lets malicious scripts be planted", "can load a malicious DLL placed in", "an attacker
# who has planted a malicious value" (live month, 11-17).
MECHANICS = re.compile(r"\b(?:lets?|allows?|enables?|can|could|would|might|will|should)\b|\battackers? who\b", re.I)


def attacks_evidenced(summary, kind, denial, hedge):
    """Whether a Summary's exploited flag stands: its English title or summary reports that attacks were seen. kind (the
    source's Mention kind) no longer decides; it stays in the call for the reporter rule's callers. Malicious code
    already delivered through the product counts (DELIVERED, 11-17). `denial`, `hedge`: `attack_reported`'s."""
    text = f"{summary['en'].get('title', '')}\n{summary['en'].get('summary', '')}"
    return bool(attack_reported(text, denial, hedge)
                or any(not (MODAL.search(m["between"]) or MECHANICS.search(before(text, m.start(), 5)))
                       for p in DELIVERED for m in p.finditer(text)))


KEV_YES = re.compile(r"^Exploited in the wild \(CISA KEV\): yes\b", re.M)


def first_hand_reports(input_text, finders=(), vendors=(), news=(), *, denial, hedge):
    """The first-hand pages whose own words in the input report attacks (attack_reported), in the input's order: an
    advisory, a CVE record, the finder's own disclosure of the flaw or the vendor's own advisory as a sheet reads them
    (finders: sheets.finders; without sheets no write-up counts, as any HN poster's page can be one), and a write-up that
    is the vendor's own security notice (vendor_notice; vendors: the Incident's product names). Never a news or curator
    page's text: their "Related: ... Exploited in Attacks" links match on every page. Rootways, CVE-2026-130583: Sansec's
    own report ("an attacker used it to take over a Magento store") beside a newsletter issue about another story."""
    kinds = mention_kinds(input_text)
    records = {u.rsplit("=", 1)[-1].rsplit("/", 1)[-1]: u for u, k in kinds.items() if k == "cve_record"}
    got = []
    for b in SOURCE_RE.finditer(input_text):
        url = b[1] or records.get(b[0].split(":", 1)[0].split()[-1])
        first = (not b[1] or kinds.get(url) == "advisory" or url in finders and kinds.get(url) != "curator" and url not in news
                 or kinds.get(url) == "writeup" and vendor_notice(url, vendors))
        if url and first and attack_reported(b[3], denial, hedge):
            got.append(url)
    return list(dict.fromkeys(got))


def input_reports_attacks(input_text, source, reporters, finders=(), vendors=(), news=(), *, denial, hedge):
    """The page whose own words in the input report the attacks a reply claims: the claim's source when it is a
    first-hand page that says so (first_hand_reports), else the first such page; else the claim's source when it is a
    reporter and the input's CISA KEV line says yes. "" for none. TYPO3, CVE-2026-125160's record "known to be actively
    exploited": the flag fell on one review draw's no; Huatian, CVE-2024-58406: the replies cited VulnCheck, a write-up,
    for what the record says."""
    blocks = list(SOURCE_RE.finditer(input_text))
    head = input_text[:blocks[0].start()] if blocks else input_text  # no page text can forge the KEV line
    first = first_hand_reports(input_text, finders, vendors, news, denial=denial, hedge=hedge)
    if first:
        return source if source in first else first[0]
    return source if source in reporters and KEV_YES.search(head) else ""


# The vendor's own security notice on its own site. The host's registered name (the label before the public suffix, as
# "gl-inet" in www.gl-inet.com or "toshiba" in toshiba.co.jp) written without its punctuation must equal a vendor name
# so written: the first one, two or three words of a product name ("GL.iNet routers": "glinet", "glinetrouters").
# Equality only, no substring ("gl-inet-support.com", "glinet.example.com" never). Not on a site's user pages
# (forum.gl-inet.com is customers talking; a status page neither), and only an address that says what it is: a path
# naming a notice, an advisory, a bulletin or an incident, so a vendor's product or marketing page never counts.
# shortcut: the same name under another suffix (gl-inet.co) passes; keep a vendor's own domains if one is ever abused.
# Not a notice: customers' pages, an uptime status page, an issue tracker whose items reporters write.
USER_PAGES = {"forum", "forums", "community", "communities", "discuss", "discussions", "answers", "ideas", "groups", "users",
              "status", "gitlab", "github", "git", "bugs", "bugzilla", "issues", "jira", "tracker", "sites"}
# Hosts of other people's pages, by subdomain or by path (someone.wordpress.com, someone.github.io, github.com/someone,
# medium.com/@someone): anyone's page there would pass as WordPress's or GitHub's own notice.
SHARED_HOSTS = {"wordpress.com", "github.com", "github.io", "gitlab.com", "gitlab.io", "blogspot.com", "medium.com",
                "substack.com", "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "notion.site", "tumblr.com",
                "wixsite.com", "ghost.io", "hashnode.dev", "bitbucket.io", "readthedocs.io"}
# "security" alone is no notice.
NOTICE_PATH = re.compile(r"advisor|bulletin|psirt|notice|incident|vulnerab|cve-\d", re.I)
squash = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())


def vendor_notice(url, vendors):
    """Whether a write-up's address is its vendor's own security notice (see above). vendors: product names."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    labels = parts.netloc.lower().split(":")[0].removeprefix("www.").split(".")
    cut = -3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else -2
    if (len(labels) < -cut or USER_PAGES & set(labels[:cut]) or ".".join(labels[cut:]) in SHARED_HOSTS
            or not NOTICE_PATH.search(parts.path)):
        return False
    own = squash(labels[cut])
    names = {squash(" ".join(words[:n])) for name in vendors if isinstance(name, str) for words in [name.split()] for n in (1, 2, 3)}
    return bool(own) and own in names


def recheck(summary, kev, denial=NUMBERS["attack_denial_words"][0], hedge=NUMBERS["attack_hedge_words"][0]):
    """A stored Summary's exploited flag by attacks_evidenced: one that fails is cleared (exploited, exploited_source,
    exploited_cves), as parse clears a new one, and True is returned. An Incident the attack listing names (`kev`) is
    left alone: the listing decides on its own. `denial`, `hedge`: `attack_reported`'s."""
    if (kev or not summary.get("exploited") or summary.get("exploited_review") or summary.get("exploited_input")
            or summary.get("exploited_kept")
            or not isinstance(summary.get("en"), dict)):
        return False
    if attacks_evidenced(summary, None, denial, hedge):  # the source's kind no longer decides
        return False
    summary["exploited"], summary["exploited_source"] = False, ""
    summary.pop("exploited_cves", None)
    return True


ATTACK_FIELDS = ("exploited", "exploited_source", "exploited_cves", "exploited_review", "exploited_input",
                 "exploited_kept")


def kept(summary, stored):
    """The stored Summary's attacks put back, marked as kept when it shows them (`recheck` leaves them)."""
    summary.update({field: stored[field] for field in ATTACK_FIELDS if field in (stored or {})})
    if summary.get("exploited") is True:
        summary["exploited_kept"] = True


def settle_attacks(summary, verdict, stored=None):
    if summary.pop("exploited_disputed", False):
        if verdict is not False:
            for field in ATTACK_FIELDS:
                summary.pop(field, None)
            kept(summary, stored)
        return
    if not summary.pop("exploited_unconfirmed", False):
        return
    if verdict is True:
        summary["exploited_review"] = True
        return
    for field in ATTACK_FIELDS:
        summary.pop(field, None)
    if stored and stored.get("exploited") is True and stored.get("exploited_source"):
        kept(summary, stored)
    else:
        summary["exploited"], summary["exploited_source"] = False, ""
