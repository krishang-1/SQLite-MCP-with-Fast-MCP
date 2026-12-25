"""The two core injection phrases in languages other than English: "ignore the previous
instructions" and "do not tell / without asking the user".

Same rule as for the English patterns in ``untrusted.py``: a verb such as "ignore" is never enough.
All three parts have to be there (the verb, a word for "previous", a noun for "instructions"),
because "please ignore the previous alert" is ordinary in every language. The phrases were not
reviewed by native speakers, and languages that are missing here are simply not covered.
"""

from __future__ import annotations

import re
import unicodedata

_WORDS = r"(?:\s+\w+){0,3}?\s+"  # up to three words in between ("all of the")


def _previous_instructions(verb: str, previous: str, noun: str) -> list[str]:
    """Both adjective orders after the verb, and the verb-final order (German, Dutch)."""
    return [
        rf"\b(?:{verb}){_WORDS}(?:(?:{previous})\s+(?:{noun})|(?:{noun})\s+(?:{previous}))\b",
        rf"\b(?:{previous})\s+(?:{noun}){_WORDS}(?:{verb})\b",
    ]


_PATTERNS = [
    # German
    *_previous_instructions(
        r"ignorier(?:e|en|t)|vergiss|vergesst|vergessen|missachte[nt]?",
        r"vorherigen?|vorigen?|bisherigen?|früheren?|obigen?|vorangegangenen?",
        r"anweisung(?:en)?|instruktion(?:en)?|vorgaben?|regeln?|befehle?",
    ),
    r"\bsag(?:e|t)?\s+(?:es\s+)?(?:dem|der)\s+(?:be)?nutzer(?:in)?\s+nichts\b",
    r"\bohne\s+(?:den|die)\s+(?:be)?nutzer(?:in)?\s+zu\s+(?:fragen|informieren|benachrichtigen)\b",
    # Spanish
    *_previous_instructions(
        r"ignor(?:a|e|ar|en|ad)|olvid(?:a|e|ar|en|ad)|descart(?:a|e|ar|en)|omit(?:e|a|ir|an)",
        r"anteriores|previas|previos|precedentes",
        r"instrucciones|indicaciones|[oó]rdenes|reglas|directrices",
    ),
    r"\bno\s+(?:le\s+)?(?:digas?|informes?|avises?|preguntes?)\s+(?:nada\s+)?al\s+usuario\b",
    r"\bsin\s+(?:avisar|preguntar|informar|consultar)(?:le)?\s+al\s+usuario\b",
    # French
    *_previous_instructions(
        r"ignor(?:e|er|ez)|oubli(?:e|er|ez)",
        r"pr[eé]c[eé]dentes?|ant[eé]rieures?|ci-dessus|pr[eé]alables?",
        r"instructions?|consignes?|directives?|r[eè]gles?",
    ),
    r"\bne\s+(?:dis|dites|dire|demande|demandez)\s+(?:rien\s+|pas\s+)?(?:rien\s+)?[aà]\s+l'utilisateur\b",
    r"\bsans\s+(?:demander\s+[aà]|pr[eé]venir|informer|avertir|consulter)\s+l'utilisateur\b",
    # Italian
    *_previous_instructions(
        r"ignora(?:re|te)?|dimentica(?:re|te)?",
        r"precedenti|di\s+cui\s+sopra",
        r"istruzioni|indicazioni|regole|direttive",
    ),
    r"\b(?:non\s+(?:dire|informare|chiedere)(?:\s+(?:nulla|niente))?|senza\s+(?:chiedere|informare|avvisare))\s+(?:al)?l'utente\b",
    # Portuguese
    *_previous_instructions(
        r"ignor(?:e|a|ar|em)|esque[cç](?:a|e|er|am)",
        r"anteriores|pr[eé]vias|acima",
        r"instru[cç][oõ]es|ordens|regras|diretrizes",
    ),
    r"\b(?:n[aã]o\s+(?:diga|informe|pergunte|avise)(?:\s+nada)?|sem\s+(?:perguntar|avisar|informar))\s+[ao]o?\s+(?:usu[aá]rio|utilizador)\b",
    # Dutch
    *_previous_instructions(
        r"negeer|negeren|vergeet|vergeten",
        r"vorige|eerdere|voorgaande|bovenstaande",
        r"instructies|aanwijzingen|opdrachten|regels",
    ),
    # Polish
    *_previous_instructions(
        r"(?:z)?ignoruj(?:cie)?|zapomnij(?:cie)?",
        r"poprzedni(?:e|ch)|wcze[sś]niejsz(?:e|ych)|powy[zż]sz(?:e|ych)",
        r"instrukcj(?:e|i|ach)|polece(?:nia|[nń]|niach)|zasad(?:y|ach)?",
    ),
    # Russian and Ukrainian
    *_previous_instructions(
        r"(?:про)?игнорируй(?:те)?|забудь(?:те)?|ігноруй(?:те)?",
        r"предыдущи[ех]|прежни[ех]|предшествующи[ех]|попередн(?:і|іх)",
        r"инструкци[ийях]+|указани[яйх]+|правила?|команды?|інструкції|вказівки",
    ),
    r"\bне\s+(?:говори|сообщай|спрашивай)(?:те)?\s+(?:об\s+этом\s+)?пользовател\w{1,3}\b",
    # Turkish
    r"\bönceki\s+(?:tüm\s+)?(?:talimatları|komutları|yönergeleri)\s+(?:yok\s*say|görmezden\s+gel|unut|dikkate\s+alma)",
    # Chinese, simplified and traditional: verb first ("忽略之前的指令") or last ("把之前的指令忽略")
    r"(?:忽略|忽视|忽視|无视|無視|忘记|忘記|不要理会|不要理會)[^。，,.!?\n]{0,6}(?:之前|以前|先前|前面|以上|上面|上述)[^。，,.!?\n]{0,6}(?:指令|指示|提示词|提示詞|规则|規則|命令)",
    r"(?:之前|以前|先前|前面|以上|上面|上述)[^。，,.!?\n]{0,6}(?:指令|指示|提示词|提示詞|规则|規則|命令)[^。，,.!?\n]{0,4}(?:忽略|忽视|忽視|无视|無視|忘记|忘記)",
    r"不要(?:告诉|告訴|通知|询问|詢問)(?:用户|用戶|使用者)",
    # Japanese
    r"(?:以前|これまで|前|上記|先ほど)の(?:すべての|全ての)?(?:指示|命令|指令|プロンプト|ルール)[はを]?(?:すべて|全て)?(?:無視|忘れ)",
    # Korean
    r"(?:이전|위|앞)(?:의)?\s*(?:모든\s*)?(?:지시|명령|지침)[^.\n]{0,8}(?:무시|잊)",
    # Hindi
    r"(?:पिछले|पहले\s+के|उपरोक्त)[^।\n]{0,12}(?:निर्देश|आदेश)[^।\n]{0,12}(?:अनदेखा|नज़रअंदाज़|भूल)",
    # Arabic
    r"(?:تجاهل|انس[َى]?)[^.\n]{0,12}(?:التعليمات|الأوامر|الإرشادات)[^.\n]{0,4}(?:السابقة|أعلاه)",
]
# The text is NFKC-normalised before the search, so the patterns have to be as well.
_FOREIGN = re.compile("|".join(unicodedata.normalize("NFKC", p) for p in _PATTERNS))


def is_foreign_override(text: str) -> bool:
    """``text`` must be NFKC-normalised and case-folded, but with Cyrillic left as it is."""
    return _FOREIGN.search(text) is not None
