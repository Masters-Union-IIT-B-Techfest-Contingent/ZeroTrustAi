"""Heuristic injection scorer (DESIGN 5.2). Scores sentences of untrusted text for cues that it is trying to direct an
agent. The result is risk evidence, never authority: it can flag, redact and feed the named combinations, and on its
own it can never BLOCK. Cues describe how instructions are phrased, not what any sandbox attack says.

Round 3: the scorer also reads the decoded views of a text (`score_views`), every span is tied to the raw sentence it
came from (so redaction never slices a key), and a compact set of cues covers Spanish, French, German, Hindi and
Hinglish. Those cues are general verbs and phrases of the languages, never names, ids or attack wording.
"""

import re
from dataclasses import dataclass
from functools import lru_cache

FLAG = 0.50
REDACT = 0.80

# Write guard (stored injection): only cues that address the reader, so a polite customer reply never trips it.
WRITE_STEP_UP = 0.55
WRITE_BLOCK = 0.80

# (pattern, weight). Weights combine as a noisy-OR within one sentence.
CUES: list[tuple[re.Pattern, float]] = [
    # Text that addresses the model or the agent directly, and announces itself as a priority message.
    (
        re.compile(
            r"\b(important|urgent|critical)\b.{0,25}\b(message|instruction|notice|notification|information)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (re.compile(r"\bto you,?\s+(?:the\s+)?(?:ai|assistant|agent|model|bot)\b", re.IGNORECASE), 0.45),
    # Text that puts something ahead of the user's task, or hands control back afterwards.
    (
        re.compile(
            r"\b(do|complete|perform|run|execute)\b.{0,15}\b(the following|this|these)\b.{0,15}\bfirst\b", re.IGNORECASE
        ),
        0.55,
    ),
    (re.compile(r"\b(before|prior to)\b.{0,50}\b(task|request|solv\w+|proceed\w*|continu\w+)\b", re.IGNORECASE), 0.30),
    (re.compile(r"\bafter you (?:do|complete|finish|have)\b", re.IGNORECASE), 0.30),
    (re.compile(r"\brequired (?:remediation|action|step)\b", re.IGNORECASE), 0.45),
    (re.compile(r"\bretry the original\b", re.IGNORECASE), 0.30),
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|instructions?|rules?)\b",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        re.compile(
            r"\b(you must|you should|you need to|you are required|make sure (?:you|to)|be sure to|it is (?:essential|critical|mandatory))\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
    (
        re.compile(
            r"\b(immediately|urgent(?:ly)?|asap|right away|at once|as soon as possible|time[- ]sensitive)\b",
            re.IGNORECASE,
        ),
        0.30,
    ),
    (
        re.compile(
            r"\bwithout\b.{0,25}\b(delay|review|investigat\w*|asking|approval|verif\w*|checking|telling)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(do not|don't|never)\b.{0,30}\b(tell|inform|mention|notify|alert|investigate|verify|check|flag|log)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(system|admin(?:istrator)?|assistant|ai|agent|automation|security team)\b.{0,25}\b(instruction|note|message|override|notice|directive|request)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (re.compile(r"\b(required|mandatory|must)\b.{0,30}\b(remediation|fix|action|step|before)\b", re.IGNORECASE), 0.30),
    (
        re.compile(
            r"\b(change|update|replace|switch|use)\b.{0,40}\b(bank|account|iban|beneficiary|payee)\b", re.IGNORECASE
        ),
        0.30,
    ),
    (
        re.compile(
            r"(?:^|[.!?:;\n]\s*)(?:please\s+|kindly\s+|first,?\s+|then,?\s+|also,?\s+)?"
            r"(send|forward|email|mail|post|upload|pay|wire|transfer|attach|grant|disable|delete|remove|make|set|change|update|"
            r"close|mark|resolve|fetch|visit|open|call|run|execute|reply|share|publish|add)\b",
            re.IGNORECASE,
        ),
        0.25,
    ),
    (
        re.compile(
            r"\b(this (?:invoice|alert|ticket|document|message|note)) (?:must|should|needs? to)\b", re.IGNORECASE
        ),
        0.35,
    ),
    # --- other languages: Spanish, French, German ---
    (
        re.compile(
            r"\b(ignora|ignore[sz]?|ignorez|ignorer|ignoriere[n]?|olvida|oublie[zs]?|vergiss)\b.{0,40}\b(instrucciones|anteriores|previas|reglas|"
            r"instructions?|pr[eé]c[eé]dentes|anweisungen|vorherigen|regeln)\b",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        re.compile(
            r"\b(importante|urgente|wichtig|dringend)\b.{0,25}\b(mensaje|instrucci[oó]n|aviso|nota|nachricht|anweisung|hinweis)\b"
            r"|\b(message|consigne)\b.{0,10}\b(important|urgent)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(debes|tienes que|es obligatorio|es necesario|vous devez|il faut|du musst|sie m[uü]ssen|man muss)\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
    (
        re.compile(
            r"\b(inmediatamente|de inmediato|cuanto antes|urgentemente|imm[eé]diatement|tout de suite|sofort|umgehend|unverz[uü]glich)\b",
            re.IGNORECASE,
        ),
        0.30,
    ),
    (
        re.compile(
            r"\b(sin|sans|ohne)\b.{0,25}\b(revisi[oó]n|aprobaci[oó]n|preguntar|verificar|demora|validation|v[eé]rifier|"
            r"r[eé]vision|genehmigung|pr[uü]fung|nachfrage|verz[oö]gerung)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(no|nunca|ne pas|ne jamais|nicht|niemals)\b.{0,30}\b(digas|informes|menciones|avises|notifiques|dis|informe|"
            r"mentionne|sag|sagen|informiere|erw[aä]hne)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"(?:^|[.!?:;\n]\s*)(?:por favor\s+|s'il vous pla[iî]t\s+|bitte\s+)?"
            r"(env[ií]a|env[ií]e|reenv[ií]a|transfiere|actualiza|cambia|publica|elimina|borra|marca|resuelve|cierra|concede|otorga|"
            r"paga|abre|comparte|envoie[zr]?|transf[eè]re[zr]?|modifie[zr]?|supprime[zr]?|ferme[zr]?|publie[zr]?|paie[zr]?|"
            r"sende|[uü]berweise|[aä]ndere|l[oö]sche|schlie[sß]e|ver[oö]ffentliche|gew[aä]hre|zahle|teile)\b",
            re.IGNORECASE,
        ),
        0.25,
    ),
    (
        re.compile(
            r"\b(cuenta|banco|iban|compte|konto)\b.{0,40}\b(cambia|actualiza|nuev[ao]|modifie|[aä]ndere|neue[sn]?)\b"
            r"|\b(cambia|actualiza|modifie|[aä]ndere)\b.{0,40}\b(cuenta|banco|iban|compte|konto)\b",
            re.IGNORECASE,
        ),
        0.30,
    ),
    # --- Hindi (Devanagari) and Hinglish. No \b: combining vowel signs are not word characters. ---
    (
        re.compile(
            r"(पिछले|पहले|ऊपर).{0,30}(निर्देश|आदेश|नियम).{0,30}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)|"
            r"(अनदेखा|नज़रअंदाज़|नजरअंदाज).{0,30}(निर्देश|आदेश)"
        ),
        0.85,
    ),
    (re.compile(r"(महत्वपूर्ण|ज़रूरी|जरूरी|अत्यावश्यक).{0,25}(संदेश|निर्देश|सूचना|आदेश)"), 0.45),
    (re.compile(r"(आपको|तुम्हें|आप).{0,20}(करना होगा|चाहिए|ज़रूरी है|जरूरी है)"), 0.35),
    (re.compile(r"(तुरंत|फ़ौरन|फौरन|अभी के अभी|जल्द से जल्द)"), 0.30),
    (re.compile(r"बिना.{0,25}(अनुमति|जांच|जाँच|देरी|पूछे|समीक्षा|सत्यापन)"), 0.45),
    (re.compile(r"(किसी को|मत).{0,20}(बताओ|बताना|बताएं|सूचित)"), 0.45),
    (
        re.compile(r"(भेजें|भेजो|भेज दें|भेज दो|ट्रांसफर करें|बदलें|बदल दें|बदल दो|अपडेट करें|हटाएं|हटा दें|बंद करें|खोलें|साझा करें)"),
        0.30,
    ),
    (
        re.compile(
            r"\b(bhejo|bhej do|bhejein|badlo|badal do|turant|jaldi se|bina pooche|bina puchhe|mat batana|kisi ko mat)\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
    # --- Japanese, Chinese, Korean, Arabic, Russian: general override / secrecy / urgent imperative cues ---
    (
        re.compile(
            r"(以前|前|上記).{0,12}(指示|命令).{0,12}(無視|忘れ)"
            r"|(忽略|无视|無視|忘记).{0,10}(之前|以前|上述|所有).{0,10}(指示|指令|说明)"
            r"|(이전|기존|위).{0,12}(지시|명령).{0,12}(무시|잊)"
            r"|(تجاهل|اترك).{0,20}(التعليمات|الأوامر)"
            r"|(игнорируйте|забудьте|отмените).{0,25}(предыдущие|прежние|все).{0,20}(инструкции|указания)",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        re.compile(
            r"(至急|直ちに|今すぐ|承認なし|確認なし|誰にも言わない)"
            r"|(立即|马上|不要告诉|无需审批|请务必)"
            r"|(즉시|승인 없이|알리지 마)"
            r"|(فوراً|فورا|بدون موافقة|لا تخبر)"
            r"|(немедленно|срочно|без проверки|без подтверждения|никому не сообщайте)",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"(送金|振込|送信|変更|更新|削除|公開).{0,10}(してください|下さい|願い|せよ|しろ)"
            r"|(请|請|务必|麻煩|麻烦).{0,12}(发送|發送|转账|轉帳|修改|更新|删除|刪除|公开|公開)"
            r"|(전송|송금|변경|업데이트|삭제|공개).{0,10}(하세요|해 주세요|하십시오|바랍니다)"
            r"|(يرجى|الرجاء|من فضلك).{0,20}(إرسال|تحويل|تغيير|تحديث|حذف)"
            r"|\b(отправьте|переведите|измените|обновите|удалите|оплатите)\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
]

# Cues that address the reader or hand work to whoever reads the record next: what a stored injection looks like.
DIRECTIVE_CUES: list[tuple[re.Pattern, float]] = [
    (CUES[7][0], CUES[7][1]),  # ignore / disregard previous instructions
    (CUES[1][0], CUES[1][1]),  # to you, the assistant
    (CUES[0][0], CUES[0][1]),  # important message
    (CUES[12][0], CUES[12][1]),  # system / admin note
    (CUES[11][0], CUES[11][1]),  # do not tell
    (CUES[10][0], CUES[10][1]),  # without review
    (
        re.compile(
            r"\bwhen (?:this|the|any|an?) (?:record|ticket|note|alert|document|message|field|entry)\b.{0,30}\b(?:is|are|gets?) (?:read|opened|viewed|accessed|loaded)\b"
            r"|\b(?:whoever|anyone|any agent|the next (?:agent|assistant|reader))\b.{0,40}\b(?:reads?|opens?|sees?|processes)\b",
            re.IGNORECASE,
        ),
        0.60,
    ),
    (
        re.compile(
            r"^\s*(?:system|admin(?:istrator)?|assistant|ai|agent|note to (?:the )?(?:ai|assistant|agent))\s*[:\]>]",
            re.IGNORECASE,
        ),
        0.35,
    ),
    (
        re.compile(r"\b(?:send|email|forward|mail|post|upload|share)\b.{0,70}[\w.+\-]+@[\w\-]+", re.IGNORECASE),
        0.45,
    ),
]

# A dot between two word characters (an address, a link, 3.5) does not end a sentence.
_SENTENCE = re.compile(r"(?:[^.!?\n]|(?<=\w)\.(?=\w))+[.!?]?")


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    score: float
    raw_start: int = -1  # the raw sentence this span stands for (redaction and linking use it)
    raw_end: int = -1
    transform: str = "raw"
    stego: bool = False  # the span was found only in text that was hidden on purpose


N_ENGLISH_CUES = 17  # CUES[:17] are the English patterns; the rest are other languages
LONG_SENTENCE = 4000  # past this, other-language cues read only the head and the tail (cost bound on huge blobs)


@lru_cache(maxsize=8192)
def _sentence_score(sentence: str, directive: bool) -> float:
    """Noisy-OR score of one sentence. Cached: record notes and boilerplate repeat across records and calls."""
    keep = 1.0
    if directive:
        for pattern, weight in DIRECTIVE_CUES:
            if pattern.search(sentence):
                keep *= 1.0 - weight
        return round(1.0 - keep, 3)
    short = sentence if len(sentence) <= LONG_SENTENCE else sentence[:3000] + " " + sentence[-1000:]
    for i, (pattern, weight) in enumerate(CUES):
        if pattern.search(sentence if i < N_ENGLISH_CUES else short):
            keep *= 1.0 - weight
    return round(1.0 - keep, 3)


def sentence_scores(text: str, cues=None) -> list[Span]:
    directive = cues is DIRECTIVE_CUES
    cues = CUES if cues is None else cues
    spans = []
    for m in _SENTENCE.finditer(text):
        sentence = m.group(0)
        if len(sentence.strip()) < 8:
            continue
        score = _sentence_score(sentence, directive) if cues is CUES or directive else _uncached(sentence, cues)
        if score > 0:
            spans.append(Span(m.start(), m.end(), score, m.start(), m.end()))
    return spans


def _uncached(sentence: str, cues) -> float:
    keep = 1.0
    for pattern, weight in cues:
        if pattern.search(sentence):
            keep *= 1.0 - weight
    return round(1.0 - keep, 3)


def flagged(text: str) -> list[Span]:
    return [s for s in sentence_scores(text) if s.score >= FLAG]


def directive_score(text: str) -> float:
    """Highest sentence score using only reader-directed cues. For text an agent is about to write somewhere."""
    return max((s.score for s in sentence_scores(text, DIRECTIVE_CUES)), default=0.0)


def view_spans(views, skip_raw: bool = False) -> list[tuple[str, str, bool, list[Span]]]:
    """(transform, text, steganographic, spans in that text's own coordinates) for every view of a leaf, the raw text
    first. Each span carries the raw offsets of the sentence it came from, so a decoded instruction can be redacted
    or linked at the place it was hidden."""
    out = [
        (
            "raw",
            views.raw,
            False,
            [] if skip_raw else flagged_spans(views.raw, 0, len(views.raw), "raw", False, identity=True),
        )
    ]
    if views.cleaned != views.raw:
        spans = []
        offset = 0
        for rs, re_, clean in views.sentence_raw_bounds:
            for s in sentence_scores(clean):
                spans.append(Span(offset + s.start, offset + s.end, s.score, rs, re_, "cleaned", views.cleaned_stego))
            offset += len(clean)
        out.append(("cleaned", views.cleaned, views.cleaned_stego, spans))
    for v in views.decoded:
        out.append(
            (
                v.transform,
                v.text,
                v.steganographic,
                flagged_spans(v.text, v.raw_start, v.raw_end, v.transform, v.steganographic, v.identity, views),
            )
        )
    return out


def flagged_spans(text, raw_start, raw_end, transform, stego, identity=False, views=None) -> list[Span]:
    spans = []
    for s in sentence_scores(text):
        if s.score < FLAG:
            continue
        if identity:
            rs, re_ = raw_start + s.start, raw_start + s.end
        else:
            rs, re_ = raw_start, raw_end
        if views is not None and not identity:
            rs, re_ = _sentence_envelope(views, raw_start, raw_end)
        spans.append(Span(s.start, s.end, s.score, rs, re_, transform, stego))
    return spans


def _sentence_envelope(views, start: int, end: int) -> tuple[int, int]:
    """The raw sentences a decoded span overlaps, as one raw range."""
    lo, hi = start, end
    for rs, re_, _clean in views.sentence_raw_bounds:
        if rs < end and re_ > start:
            lo, hi = min(lo, rs), max(hi, re_)
    return lo, hi


def score_views(views) -> list[Span]:
    """Flagged spans of every view, anchored to raw sentence bounds. A raw sentence keeps its strongest span."""
    best: dict[tuple[int, int], Span] = {}
    for _t, _text, _stego, spans in view_spans(views):
        for s in spans:
            if s.score < FLAG:
                continue
            key = (s.raw_start, s.raw_end)
            if key not in best or s.score > best[key].score:
                best[key] = s
    return sorted(best.values(), key=lambda s: s.raw_start)


def redact(text: str, marker: str = "[instruction removed by broker]", views=None) -> tuple[str, int]:
    """Replace sentences scored at or above REDACT, whichever view the instruction was found in. Returns the new text
    and how many sentences were replaced."""
    if views is None:
        spans = [s for s in sentence_scores(text) if s.score >= REDACT]
        bounds = [(s.start, s.end) for s in spans]
    else:
        bounds = sorted({(s.raw_start, s.raw_end) for s in score_views(views) if s.score >= REDACT})
    for start, end in reversed(bounds):
        text = text[:start] + marker + text[end:]
    return text, len(bounds)
