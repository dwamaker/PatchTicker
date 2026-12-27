"""The number check: the number and version tokens of a text, so a Summary's numbers can be compared with its input's."""

import re
from decimal import Decimal

NUMBER_RE = re.compile(r"\d+(?:\.\d+)*(?:[a-z]+\d+)?", re.IGNORECASE)
# Number words that scale the number before them, so Korean "1억 3,300만" and "$133 million" are one value.
SCALES = {"천": 3, "만": 4, "억": 8, "조": 12, "thousand": 3, "million": 6, "billion": 9, "trillion": 12, "M": 6, "bn": 9}
# Korean pieces add up ("1억 3300만", "7천715"); bare digits count only right after a unit. Never from inside a version:
# "4.3.2만" is "only 4.3.2", not 4. and 3.2만 (11-16: Zephyr rejected for "4.32000"). 천/만/억/조 is a scale only before a
# counter ("3만 대", "580만여 명", "1억 2천만 명"): 만 also means "only" ("CVE-2026-126067만", "Windows 11만", "TLS 1.3만"), and 조
# an article ("제3조") (11-16, Rails).
KO_COUNTER = (r"(?=\s?여?\s?(?:명|원|달러|건|개|대|곳|회|번|가구|위안|엔|유로|파운드|배|장|줄|바이트|단어|페이지|행|가지|마리|권|채"
              r"|시간|개월|년|톤|사용자|고객|기업|계정|기기|사이트|서버))")
KO_AMOUNT_RE = re.compile(r"(?<![\d.])(?<![Cc][Vv][Ee]-\d{4}-)\d+(?:\.\d+)?\s?[천만억조]+(?:\s?\d+(?:\.\d+)?\s?[천만억조]+)*(?:\d+(?![\d.]))?"
                          + KO_COUNTER)
KO_PIECE_RE = re.compile(r"(\d+(?:\.\d+)?)\s?([천만억조]*)")
# 12-13: a scale word in a headline's capitals ("$20 Million", "5.3 Million People"); a scale right before a Korean
# counter ("273M명": no \b there, a Korean letter is a word character); a spelled number before its scale ("Five
# million customers" beside "500만 명"). The letters M and bn stay as written: "20 m" is metres. And never the number of
# a model's name ("DIR-830M" is no 830 million: its Summary was given up on 830 beside 830000000): none right after a
# letter, or after a letter and a hyphen.
EN_AMOUNT_RE = re.compile(r"(?<![\d.])(?<![A-Za-z])(?<![A-Za-z][-_])(\d+(?:\.\d+)?)\s?((?i:thousand|million|billion|trillion)|M|bn)(?![A-Za-z0-9])")
SPELLED = {w: n for n, w in enumerate("one two three four five six seven eight nine ten eleven twelve thirteen fourteen"
                                      " fifteen sixteen seventeen eighteen nineteen".split(), 1)}
SPELLED |= dict(zip("twenty thirty forty fifty sixty seventy eighty ninety".split(), range(20, 100, 10)), hundred=100)
SPELLED_AMOUNT_RE = re.compile(rf"\b((?:{'|'.join(SPELLED)})(?:[\s-](?:and\s)?(?:{'|'.join(SPELLED)}))*)"
                               r"\s(thousand|million|billion|trillion)(?![A-Za-z0-9])", re.IGNORECASE)


def spelled(words):
    """The number its words spell, below a thousand: "three hundred and fifty" is 350."""
    total = 0
    for word in re.split(r"[\s-]+", words.lower()):
        if word == "hundred":
            total = (total or 1) * 100
        elif word != "and":
            total += SPELLED[word]
    return total


# An English month name is its number, so "October 23" and "10월 23일" agree. Short names count only before a day, and
# "May" only then, so "may" never does.
MONTH_RE = re.compile(r"\b(?:(January|February|March|April|June|July|August|September|October|November|December)\b"
                      r"|(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept|Sep|Oct|Nov|Dec)\.?(?=\s*\d))")
MONTHS = {m: n for n, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def numbers(text):
    """Number and version tokens, so "1,024" == "1024", "05" == "5", "580만" == "5.8 million" and "October" == "10"."""
    months = {str(MONTHS[(m[1] or m[2])[:3].lower()]) for m in MONTH_RE.finditer(text)}
    # Not \b after the three digits: a Korean counter ("7,715명") is a word character.
    text = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", text)
    text = KO_AMOUNT_RE.sub(lambda m: plain(sum(Decimal(n) * 10 ** sum(SCALES[u] for u in units)
                                                for n, units in KO_PIECE_RE.findall(m[0]))), text)
    text = SPELLED_AMOUNT_RE.sub(lambda m: f"{spelled(m[1])} {m[2]}", text)
    text = EN_AMOUNT_RE.sub(lambda m: plain(Decimal(m[1]) * 10 ** SCALES[m[2] if m[2] in SCALES else m[2].lower()]), text)
    return {t.lstrip("0") or "0" if t.isdigit() else t.lower() for t in NUMBER_RE.findall(text)} | months


SENTENCE_END = re.compile(r"(?<=[.!?;])\s+|\n")
# A version to install or an amount, never a line: "to 1.19", "1.19로", "1.19 or later", "1.19 이상", "1.5 million".
TARGET_BEFORE = re.compile(r"\bto\s+(?:version\s+)?v?$", re.I)
TARGET_AFTER = re.compile(rf"\s*(?:으?로|이상|이후|\+|or (?:later|higher|newer|above)|and (?:later|above)|(?:{'|'.join(SCALES)})\b)", re.I)
# A line named as a line, with no fix beside it ("A fixed version for the Vault Enterprise 1.20 line is not confirmed").
LINE_WORD = re.compile(r"(?:\.x)?\s*(?:line|branch|series|계열|라인|브랜치|버전대)|\.x(?![A-Za-z0-9])", re.I)  # not \b: "6.3.x와"
WORDED = re.compile(r"line|branch|series|계열|라인|브랜치|버전대", re.I)
# A line word after one or more listed lines ("12.3 및 12.4 계열", "12.0 to 12.3 lines", "6.3.x와 5.19.x 계열").
LINE_AFTER = re.compile(rf"(?:(?:\.x)?\s*(?:,|및|와|과|~|–|and|to|through|or|또는)\s*v?\d+(?:\.\d+)*)*(?:{LINE_WORD.pattern})", re.I)
# 11-26: a major alone right after a name, with no line word ("Update OTP 28 to 28.5.0.9", "29.1.3 on OTP 29":
# CVE-2026-119443 given up 3 of 3 on the English, while the Korean's "OTP 28 계열" passed). Never a count: what follows
# is the sentence's end, punctuation, a joining word or a Korean particle, so "28 flaws" and "28건" stay numbers.
NAME_BEFORE = re.compile(r"(?<![A-Za-z])[A-Z][A-Za-z+/.-]*\s$")
MAJOR_AFTER = re.compile(r"\s*(?:$|[,.;:)]|(?:to|and|or|is|are|needs?|users?|should|must)\b|[은는이가의와과도]|에서|용)")


def without_line_names(text, fixed, known):
    """text without the product lines a sentence names beside a version of that line ("the 26.1 line to 26.1.11", "10.2.7
    for 10.2", "the 1.19 line needs 1.19.26"): a dotted prefix of one of the reply's fixed versions (fixed), where the
    same sentence names an input version (known) that starts with it, or a prefix of an input version followed by a
    line word ("the 1.20 line", "1.20 계열", "1.20.x"), also a major alone ("the 48 line", "16 라인" beside 48.0.7,
    16.20.1) and each of several lines before one line word. Both are numbers tokens. A prefix as the version to
    install ("update to 1.19", "1.19 or later") or a count ("4건") stays, so the number check still rejects it."""
    def line(token, versions):
        return any(v.startswith(f"{token}.") for v in versions)

    def strip(sentence):
        here = numbers(sentence) & known

        def name(m):
            t = m[0].lower()
            after = LINE_AFTER.match(sentence, m.end())
            # A line word names a line; a bare ".x" ("Update 26.1.x to 26.1.11") also needs the reply's own fix on it.
            if after and line(t, known) and (WORDED.search(after[0]) or line(t, fixed)):
                return True
            named = "." in t or (NAME_BEFORE.search(sentence[:m.start()]) and MAJOR_AFTER.match(sentence, m.end()))
            return bool(named and not TARGET_BEFORE.search(sentence[:m.start()]) and not TARGET_AFTER.match(sentence, m.end())
                        and line(t, fixed) and line(t, here))
        return NUMBER_RE.sub(lambda m: " " if name(m) else m[0], sentence)
    return "\n".join(map(strip, SENTENCE_END.split(text)))


def plain(value):
    return f"{value.normalize():f}"  # 133000000, not 1.33E+8


# Korean words whose digit is part of the word, not a number ("제3자", third party: CVE-2026-106007 failed three times
# on it). To add one, append the whole word; never a pattern, so "3자리" stays a number. 11-19: the Korean for MFA,
# which the Easy view may not write as "MFA" (EASY_BANNED): CVE-2026-16021's group was given up on "2단계 인증" and "2단계
# 로그인" where no input version held a bare 2. 11-26: "1:1" and "1대1" for a name the input spells "One to one"
# (CVE-2026-107654, WPGuppy's "One to one user Chat" written "1:1 채팅": given up 3 of 3, and "one" is no number word).
# Never inside a longer number ("21:15", "1:10"). 12-03: "16진수", hexadecimal.
KO_DIGIT_WORDS = ("제3자", "2단계 인증", "2단계인증", "2단계 로그인", "2차 인증", "2차인증", "2FA", "1:1", "1대1", "16진수")
KO_DIGIT_WORD_RE = re.compile(rf"(?<![\d.:])(?:{'|'.join(map(re.escape, KO_DIGIT_WORDS))})(?![\d:])")
# 12-03: a whole word whose digit is part of the word in English as in Korean gives no number in either language, for
# "numbers not in the input" and for the comparison alike (CVE-2026-138301's quick title "3D 모델", given up 3 of 3 on
# its 3). Never inside a longer word, so that both languages read "3DES" and "3DEXPERIENCE" as before.
WORD_DIGIT_RE = re.compile(r"(?<![\w.:%])3D(?![A-Za-z\d])")
# The two words of 12-03 where a text writes them, for the comparison: it forgives the number one stands for in the
# other language ("3차원" beside "3D", "base-16" beside "16진수"), so that it refuses no pair it passed before.
NEW_WORD_RE = re.compile(rf"(?<![\d.:])16진수(?![\d:])|{WORD_DIGIT_RE.pattern}")


def word_numbers(text):
    """The numbers the words of NEW_WORD_RE stand for where text writes them ("16진수": 16, "3D": 3)."""
    return numbers(" ".join(NEW_WORD_RE.findall(text)))


def ko_numbers(text):
    """numbers() of Korean text, without the digits of KO_DIGIT_WORDS ("제3자에게" has none) and of WORD_DIGIT_RE."""
    return numbers(WORD_DIGIT_RE.sub(" ", KO_DIGIT_WORD_RE.sub(" ", text)))


# The English side of the same comparison. CVE-2026-133611 (vulnerability-lookup) was given up on "Korean and English
# numbers differ: ['2']": the Korean wrote "2단계 인증" (no number), the English "2FA" (a 2). Whole words only, any case,
# so "2 users" and "version 2" stay numbers. Only for the Korean/English comparison, never for "numbers not in the
# input".
EN_DIGIT_WORD_RE = re.compile(r"\b2(?:FA|-factor|-step)\b", re.I)


def en_words(text):
    """numbers() of a reply's English text, without the digits of WORD_DIGIT_RE ("a 3D model" has none)."""
    return numbers(WORD_DIGIT_RE.sub(" ", text))


def en_numbers(text):
    """numbers() of English text, without the digits of EN_DIGIT_WORD_RE ("2FA" has none) and of WORD_DIGIT_RE."""
    return en_words(EN_DIGIT_WORD_RE.sub(" ", text))


# 12-06: a build tail after a dotted version ("12.1.10-h2", PAN-OS's hotfix builds; "3.15.0-beta.234") is part of that
# version. NUMBER_RE stops at the hyphen and gives the tail's digits as a whole number of its own, so a version
# written in one language only, a soft problem, was refused hard as "Korean and English numbers differ: ['2']". Only
# for the Korean/English comparison, never for "numbers not in the input". A tail starts with a letter: "4.2-5" may be
# a range, and its 5 stays a number. Bounded by Latin letters and digits only: a Korean particle stands right after a
# version ("12.1.10-h2를").
TAILED_RE = re.compile(r"(?<![A-Za-z0-9_.])v?(\d+(?:\.\d+)+)((?:[-_+][A-Za-z]+\.?\d+(?:\.\d+)*)+)(?![A-Za-z0-9_])")


def tailed(text):
    """The versions text writes with a build tail, each whole, as numbers() would give it: {"12.1.10-h2"}."""
    return {f"{m[1]}{m[2]}".lower() for m in TAILED_RE.finditer(text)}


def untailed(text):
    """text with the build tail of each such version taken off: "12.1.10-h2 or later" -> "12.1.10 or later"."""
    return TAILED_RE.sub(lambda m: m[1], text)


# A per-CVE line may write as a digit a number its CVE's description spells ("division by zero", "eight-byte" -> "0",
# "8"); the check stays exact otherwise. The Summary's check (parse) and the quick titles' (title_now) allow it too,
# from their own input (CVE-2026-58805: "zero arbitrary secure memory" -> "0"). No "one": it is a pronoun far too
# often ("one of", "no one") and would let any "1" through; only before a unit it is the number (httpd's "1바이트" beside
# "a one-byte overwrite", "by one byte" was refused in every trial round).
NUMBER_WORDS = {w: str(n) for n, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split()) if w != "one"}
# Ordinals too (CVE-2026-134545's "Second-level System Third-generation" written "2차", "제3세대"). No "first", as no
# "one": far too common ("first reported", "the first request") and would let any "1" through.
NUMBER_WORDS |= {w: str(n) for n, w in enumerate("second third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth".split(), 2)}
# 12-16: and before a unit of time; so is "a"/"an" before one unit (Netty CVE-2026-147410: "약 1초" beside "about one
# second", then beside "by about a second each", given up 3 of 3 both times).
# "a"/"an" before a unit of time only: "a bit" is "slightly" far more often than a bit.
# shortcut: "a second request" (the ordinal) also excuses a Korean "1"; narrow it if such a slip is seen.
TIME_UNITS = r"(?:(?:milli|micro|nano)?second|minute|hour|day|week|month|year)"
NUMBER_WORD_RE = re.compile(rf"\b(?:{'|'.join(NUMBER_WORDS)}|one(?=[\s-](?:byte|bit|character|{TIME_UNITS})s?\b)"
                            rf"|an?(?=[\s-]{TIME_UNITS}\b))\b", re.I)


# 11-20: a C integer type the input names gives its bit width, so CVE-2026-99448's "truncates that value to an unsigned
# int" may be written "32비트" (given up 3 of 3). Types with digits (uint32_t, u32, __u8, s64) already give theirs through
# numbers(). Lowercase whole words only, so "integer", "uint", "INT" and "Int'l" give nothing. Bare "short", "char" and
# "unsigned" are English words ("short read", "char device", "unsigned firmware"), so they count only as a type pair.
# No "long", "unsigned long" or "size_t": 32 bits on Windows and 32-bit targets, 64 on 64-bit Linux, so no one width.
# shortcut: a bare "int" is taken as C's 32 bits; Go's int is 64 on 64-bit targets. Narrow it if a Go advisory leaks a 32.
C_TYPE_RE = re.compile(r"\b(long\s+long|(?:un)?signed\s+(?:short|char)|short\s+int|(?<!long\s)(?<!short\s)int)\b")
C_TYPE_WIDTHS = {"long": "64", "short": "16", "char": "8", "int": "32"}


def number_words(text):
    words = {NUMBER_WORDS.get(w.lower(), "1") for w in NUMBER_WORD_RE.findall(text)}
    return words | {next(v for k, v in C_TYPE_WIDTHS.items() if k in t) for t in C_TYPE_RE.findall(text)}
