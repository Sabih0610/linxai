"""Offline phrase matcher that sits in front of the local model.

The small model is asked to understand every request. Most requests are ordinary wordings of a
dozen actions, so they are matched here first against example phrasings (ai/phrases.json plus the
owner's own, learned wordings) with a weighted token score and a character-trigram score. Standard
library only: no network, no model, no embeddings.

What a match is: a PROPOSAL of one typed action. The caller (ai.local_planner) runs the same
refusal rules before and the same guards after it as for a model answer, builds the plan with the
existing typed parsers and the registry, and the result still goes through preview, digest
confirmation and the broker. A phrase can only select an action this table already knows; it can
never add an action, a parameter kind or a privilege.

Anything the matcher is not sure about (a score under the threshold, two close winners, a parameter
it cannot extract with certainty) returns None and the request goes to the model as before. When the
model is not sure either, `suggest` gives the planner up to three close actions to ask the owner about.

Learned wordings (LearnedPhrases) are untrusted text: plain JSON in a private per-user file, bounded
in count and length, restricted to a character set, tied to an action that already exists, and used
only as extra examples for this scorer.
"""
from dataclasses import dataclass
import difflib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import unicodedata

from operations.registry import UnsupportedAction

ACCEPT = 0.66            # best score for a proposal without the model
MARGIN = 0.15            # lead over the best phrase of any other action
SUGGEST_FLOOR = 0.60     # least score for an action to be offered as a suggestion
W_TOKEN, W_CHAR = 0.65, 0.35   # weights of the token score and the character-trigram score
MAX_SUGGESTIONS = 3
MAX_REQUEST_CHARS = 160
MAX_REQUEST_TOKENS = 24
# Learned-phrase bounds
MAX_PHRASE_CHARS = 80
MAX_PHRASE_TOKENS = 12
MAX_PER_VARIANT = 25
MAX_TOTAL = 300
MAX_FILE_BYTES = 65536
PHRASES_FILE = Path(__file__).with_name("phrases.json")

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"))
_TOKEN = re.compile(r"[A-Za-z0-9{/~][A-Za-z0-9{}._@:/~-]*")
_PLAIN_TEXT = re.compile(r"[A-Za-z0-9 .,'\u2019?!:/_@{}-]+")      # nothing else is ever learned: no shell characters, no newlines
_PLACEHOLDER = re.compile(r"\{(service|port|path|name)\}")
_LEARNABLE_TOKEN = re.compile(r"[a-z0-9{}._@:/-]{1,32}")
STOP = frozenset("""please pls plz kindly can could would you me the a an my i to of is are it there now just hey for on in do does
this that with so we our us im if will""".split())
GENERIC = frozenset("""web database db app application thing things stuff something anything everything one else again back computer system machine
server box host vm pc laptop internet network site website stack daemon service services process program it that this""".split())
KNOWN_SERVICES = frozenset("""nginx apache apache2 httpd ssh sshd docker containerd cron crond redis redis-server mysql mysqld mariadb postgres postgresql
mongod mongodb cups bluetooth avahi-daemon smbd nmbd samba rsyslog systemd-resolved networkmanager network-manager ufw fail2ban
elasticsearch kibana grafana prometheus jenkins tomcat gunicorn php-fpm php8.1-fpm memcached rabbitmq-server haproxy squid vsftpd
postfix dovecot named bind9 chronyd ntp ntpd openvpn wireguard snapd cloudflared tailscaled""".split())
# A request with one of these words proposes no read: it asks for a change as well (the winning phrase
# may contain the word itself, as in "did nginx start").
CHANGE_WORDS = frozenset("""start stop restart bounce reload kill halt terminate delete remove erase wipe create install uninstall disable
enable reboot shutdown shut purge drop format write move copy rename chmod chown sudo root""".split())
_NAMES_FOLLOW = frozenset("""called named name file folder directory dir touch mkdir start stop restart status check launch bounce kill halt run
reload cycle recycle terminate of on for""".split())
_IMPERATIVE_CHANGE = frozenset("""open block allow deny close unblock permit reject forward add remove delete drop enable disable""".split())
_KIND_WORDS = {"file": frozenset("file files document text touch txt blank".split()),
               "directory": frozenset("folder folders directory directories dir subfolder mkdir".split())}
CREATE_WORDS = frozenset("create creat make new touch mkdir add generate set setup put open write need want build start".split())
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SERVICE_NAME = re.compile(r"[a-z][a-z0-9_.@-]{1,63}")
_EXAMPLES = {"service": "nginx", "port": "8080", "path": "/etc/hostname", "name": "notes.txt"}


class NeedsChoice(UnsupportedAction):
    """Neither the matcher nor the model could tell what was meant. Carries up to three actions to
    ask the owner about. It is an UnsupportedAction, so a caller that does not know about it treats
    it as the refusal it replaces: nothing is proposed."""

    def __init__(self, suggestions, text=""):
        super().__init__("I am not sure what you meant; pick one of the suggestions or say it another way")
        self.suggestions, self.text = list(suggestions)[:MAX_SUGGESTIONS], text


@dataclass(frozen=True)
class Variant:
    id: str
    action: str
    intent: str
    param: str | None
    kind: str
    label: str
    canonical: str
    phrases: tuple


@dataclass(frozen=True)
class Match:
    variant: Variant
    value: str | None
    score: float
    margin: float
    runner_up: str | None


def tokens(text):
    """[(normalised, as typed)] for one request or phrase."""
    plain = unicodedata.normalize("NFKC", str(text)).translate(_ZERO_WIDTH).replace("'", "").replace("’", "")
    out = []
    for found in _TOKEN.finditer(plain):
        raw = found.group().rstrip(".-_:")
        if raw:
            out.append((raw.lower(), raw))
    return out


def _trigrams(words):
    text = " " + " ".join(words) + " "
    return {text[i:i + 3] for i in range(len(text) - 2)}


def _read_phrases(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    variants = {}
    for key, entry in document["variants"].items():
        params = entry.get("params") or []
        variants[key] = Variant(key, entry["action"], entry.get("intent", ""), params[0] if params else None, entry.get("kind", ""),
                                entry["label"], entry["canonical"], tuple(entry["phrases"]))
    return variants


class LearnedPhrases:
    """The owner's own wordings, one private JSON file: {"version": 1, "phrases": {variant: [text, ...]}}.

    Untrusted text: only ever read as examples for the scorer. Bounded in size and count, each phrase
    limited to MAX_PHRASE_CHARS of lowercase letters, digits and a few separators, bound to a variant
    that exists, and a placeholder only where that variant takes that parameter. The file is private
    (0600); on Linux a file owned by someone else or writable by others is ignored."""

    def __init__(self, path):
        self.path = Path(path)

    def stamp(self):
        try:
            info = self.path.stat()
            return (info.st_mtime_ns, info.st_size)
        except OSError:
            return None

    def _trusted(self):
        try:
            info = self.path.stat()
        except OSError:
            return False
        if info.st_size > MAX_FILE_BYTES or not self.path.is_file():
            return False
        if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o022):
            return False
        return True

    def load(self, variants):
        """{variant id: [normalised phrase]} with everything that is not valid left out."""
        if not self._trusted():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            raw = data["phrases"] if data.get("version") == 1 and isinstance(data.get("phrases"), dict) else {}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}
        result, total = {}, 0
        for key, items in raw.items():
            variant = variants.get(key)
            if variant is None or not isinstance(items, list):
                continue
            for item in items[:MAX_PER_VARIANT]:
                clean = clean_phrase(item, variant)
                if clean and total < MAX_TOTAL and clean not in result.get(key, ()):
                    result.setdefault(key, []).append(clean)
                    total += 1
        return result

    def add(self, variant, phrase, variants):
        """Store one already-cleaned phrase; False when it is a duplicate or invalid. Oldest first out."""
        clean = clean_phrase(phrase, variant)
        if not clean or clean in variant.phrases:
            return False
        current = self.load(variants) if self._trusted() else {}
        mine = current.setdefault(variant.id, [])
        if clean in mine:
            return False
        mine.append(clean)
        del mine[:-MAX_PER_VARIANT]
        while sum(map(len, current.values())) > MAX_TOTAL:
            biggest = max(current, key=lambda k: len(current[k]))
            del current[biggest][0]
        self._write({"version": 1, "phrases": current})
        return True

    def _write(self, document):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(document, indent=1, sort_keys=True).encode()
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".phrases-")
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(data)
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def count(self, variants):
        return sum(map(len, self.load(variants).values()))

    def clear(self, variants=None):
        """Forget everything learned; returns how many phrases there were."""
        before = self.count(variants or _read_phrases(PHRASES_FILE))
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        return before


def clean_phrase(text, variant):
    """The normalised form of a learned phrase, or None when it may not be learned."""
    if not isinstance(text, str) or not 2 <= len(text) <= 400 or not _PLAIN_TEXT.fullmatch(text):
        return None
    words = [norm for norm, _ in tokens(text)]
    if not 1 <= len(words) <= MAX_PHRASE_TOKENS:
        return None
    clean = " ".join(words)
    if len(clean) > MAX_PHRASE_CHARS or any(not _LEARNABLE_TOKEN.fullmatch(w) for w in words):
        return None
    wanted = {variant.param} if variant.param else set()
    if {m.group(1) for m in _PLACEHOLDER.finditer(clean)} - wanted or clean.count("{") != clean.count("}") or \
            clean.count("{") != len(_PLACEHOLDER.findall(clean)):
        return None
    # Needs at least one ordinary word: "{service}" alone would match any request about a service.
    if not [w for w in words if w not in STOP and not _PLACEHOLDER.fullmatch(w)]:
        return None
    return clean


class PhraseMatcher:
    def __init__(self, learned=None, phrases_path=PHRASES_FILE):
        self.base = _read_phrases(phrases_path)
        self.learned = LearnedPhrases(learned) if isinstance(learned, (str, os.PathLike)) else learned
        self._stamp, self._index = object(), None

    # ---- index --------------------------------------------------------------------------------
    def index(self):
        stamp = self.learned.stamp() if self.learned is not None else None
        if self._index is not None and stamp == self._stamp:
            return self._index
        extra = self.learned.load(self.base) if self.learned is not None else {}
        variants = {k: Variant(v.id, v.action, v.intent, v.param, v.kind, v.label, v.canonical,
                               v.phrases + tuple(p for p in extra.get(k, ()) if p not in v.phrases)) for k, v in self.base.items()}
        document_frequency, vocabulary, owners = {}, set(), {}
        for variant in variants.values():
            seen = set()
            for phrase in variant.phrases:
                for norm, _ in tokens(phrase):
                    if norm not in STOP and not _PLACEHOLDER.fullmatch(norm):
                        seen.add(norm)
            for word in seen:
                document_frequency[word] = document_frequency.get(word, 0) + 1
                owners.setdefault(word, set()).add(variant.id)
            vocabulary |= seen
        count = len(variants)
        weight = {w: math.log(1 + count / n) for w, n in document_frequency.items()}
        compiled = {}
        for key, variant in variants.items():
            rows = []
            for phrase in variant.phrases:
                words = [n for n, _ in tokens(phrase) if n not in STOP]
                rows.append((phrase, frozenset(words), _trigrams(words)))
            compiled[key] = rows
        self._stamp = stamp
        self._index = {"variants": variants, "vocabulary": vocabulary, "weight": weight, "rows": compiled,
                       "unknown": math.log(1 + count / 0.5), "sorted": sorted(vocabulary), "owners": owners}
        return self._index

    def learned_count(self):
        return self.learned.count(self.base) if self.learned is not None else 0

    # ---- reading a request ------------------------------------------------------------------------
    def _content(self, text, index):
        """Content tokens [(word, as typed)], with near-miss spellings of known words corrected."""
        result = []
        vocabulary, previous = index["vocabulary"], ""
        for norm, raw in tokens(text):
            before, previous = previous, norm
            if norm in STOP:
                continue
            # A word right after "called", "folder", "restart" ... is a name the owner chose, not a misspelling:
            # "folder reports" must not become "folder ports".
            if (norm not in vocabulary and norm not in KNOWN_SERVICES and len(norm) >= 4 and norm.isalpha()
                    and before not in _NAMES_FOLLOW):
                close = difflib.get_close_matches(norm, index["sorted"], n=1, cutoff=0.8)
                if close:
                    norm = close[0]
            result.append((norm, raw))
        return result

    def _extract(self, param, content, index):
        """(value, position) of the one token that can be this parameter, else (None, None). Certainty
        or nothing: two candidates, or none, mean the model is asked instead."""
        vocabulary = index["vocabulary"]
        found = []
        if param == "port":
            found = [i for i, (n, _) in enumerate(content) if n.isdigit() and len(n) <= 5 and 1 <= int(n) <= 65535]
        elif param == "path":
            found = [i for i, (n, _) in enumerate(content) if n.startswith("/") and len(n) > 1]
        elif param == "service":
            known = [i for i, (n, _) in enumerate(content) if n in KNOWN_SERVICES]
            unknown = [i for i, (n, _) in enumerate(content) if n not in vocabulary and n not in GENERIC and n not in KNOWN_SERVICES
                       and _SERVICE_NAME.fullmatch(n)]
            found = known if len(known) >= 1 else unknown
        elif param == "name":
            found = [i for i, (n, raw) in enumerate(content) if n not in vocabulary and n not in GENERIC and _NAME.fullmatch(raw)
                     and not n.isdigit()]
        if len(found) != 1:
            return None, None
        position = found[0]
        return content[position][1], position

    def _score(self, words, index, rows):
        weight, unknown = index["weight"], index["unknown"]
        wa = {w: (1.0 if _PLACEHOLDER.fullmatch(w) else weight.get(w, unknown)) for w in words}
        total_a, grams_a, best = sum(wa.values()), _trigrams(words), 0.0
        wordset = set(words)
        for _, phrase_words, grams_b in rows:
            common = wordset & phrase_words
            total_b = sum((1.0 if _PLACEHOLDER.fullmatch(w) else weight.get(w, unknown)) for w in phrase_words)
            token_dice = 2 * sum(wa[w] for w in common) / (total_a + total_b) if total_a + total_b else 0.0
            char_dice = 2 * len(grams_a & grams_b) / (len(grams_a) + len(grams_b)) if grams_a and grams_b else 0.0
            # A phrase has to share real words with the request: two, or all it has if it has fewer. Otherwise a
            # stray word that happens to be an unknown service name ("tell me a joke") would match on the
            # one word it shares with a phrase.
            ordinary = [w for w in common if not _PLACEHOLDER.fullmatch(w)]
            needed = min(2, sum(1 for w in phrase_words if not _PLACEHOLDER.fullmatch(w)))
            # A port or path is strong evidence of its own ("who is listening on 5432").
            strong = sum(1 for w in common if w in ("{port}", "{path}"))
            overlap = len(ordinary) + strong
            if overlap < needed:
                # A misspelled word counts as the word it nearly is ("memroy usage").
                loose = [w for w in words if w not in phrase_words and not _PLACEHOLDER.fullmatch(w)]
                spare = [w for w in phrase_words if w not in wordset and not _PLACEHOLDER.fullmatch(w)]
                overlap += sum(1 for w in loose if difflib.get_close_matches(w, spare, n=1, cutoff=0.75))
            if overlap < needed:
                continue
            best = max(best, W_TOKEN * token_dice + W_CHAR * char_dice)
        return best

    def rank(self, text):
        """[(score, variant, value)] best first; value is None when a parameter the
        action needs could not be taken from the request with certainty."""
        index = self.index()
        content = self._content(text, index)
        ranked = []
        for key, variant in index["variants"].items():
            words = [n for n, _ in content]
            value = None
            if variant.param:
                value, position = self._extract(variant.param, content, index)
                if value is not None:
                    words = list(words)
                    words[position] = "{" + variant.param + "}"
            score = self._score(words, index, index["rows"][key])
            if variant.kind and not {n for n, _ in content} & _KIND_WORDS[variant.kind]:
                score *= 0.5      # "create a user called dave" is not a request for a file or folder
            ranked.append((score, variant, value))
        ranked.sort(key=lambda row: (-row[0], row[1].id))
        return ranked

    # ---- decisions -------------------------------------------------------------------------------
    def match(self, text):
        """One Match when a single action clearly wins, else None (the model is asked)."""
        if len(text) > MAX_REQUEST_CHARS or len(tokens(text)) > MAX_REQUEST_TOKENS:
            return None
        ranked = self.rank(text)
        score, variant, value = ranked[0]
        if score < ACCEPT or (variant.param and value is None):
            return None
        rival = next((row for row in ranked[1:] if row[1].action != variant.action or row[1].intent != variant.intent), None)
        lead = score - (rival[0] if rival else 0.0)
        if lead < MARGIN:
            return None
        if self._conflicts(text, variant):
            return None                 # "block port 22" is a request for a change; a read would misstate it
        index = self.index()
        for word, _ in self._content(text, index):
            owner = index["owners"].get(word)
            if owner and len(owner) <= 2 and variant.id not in owner:
                return None             # a word that belongs to one other action: the request is not clearly this one
        said = {n for n, _ in tokens(text)}
        if variant.action in ("file.create", "directory.create") and not said & CREATE_WORDS:
            return None
        return Match(variant, value, round(score, 3), round(lead, 3), rival[1].id if rival else None)

    def _conflicts(self, text, variant):
        """True when the wording asks for a change or for something else that this action does not do."""
        said = {n for n, _ in tokens(text)}
        first = tokens(text)[0][0] if said else ""
        if variant.action in _MUTATING:
            return False
        if first in _IMPERATIVE_CHANGE and not (first == "open" and variant.id == "ports.listen"):
            return True
        winning = set()
        for phrase in variant.phrases:
            winning |= {n for n, _ in tokens(phrase)}
        return bool((said & CHANGE_WORDS) - winning - {variant.action.split(".")[-1]})

    def suggest(self, text, limit=MAX_SUGGESTIONS):
        """Up to three close actions for the owner to choose from: [{id, action, label, request, example, needs}].
        `request` is the canonical phrasing to submit (None when a value the action needs is missing)."""
        out = []
        for score, variant, value in self.rank(text):
            if score < SUGGEST_FLOOR or len(out) >= min(limit, MAX_SUGGESTIONS):
                break
            if self._conflicts(text, variant):
                continue
            request = variant.canonical.format(**{variant.param: value}) if variant.param and value else \
                (variant.canonical if not variant.param else None)
            example = variant.canonical.format(**{variant.param: _EXAMPLES[variant.param]}) if variant.param else variant.canonical
            out.append({"id": variant.id, "action": variant.action, "label": variant.label, "request": request,
                        "example": example, "needs": variant.param, "value": value, "score": round(score, 3)})
        return out

    # ---- learning --------------------------------------------------------------------------------
    def template(self, original, variant_id, value):
        """The owner's wording with the parameter value replaced by its placeholder, or None."""
        variant = self.base.get(variant_id)
        if variant is None or not isinstance(original, str) or not _PLAIN_TEXT.fullmatch(original):
            return None
        words = [n for n, _ in tokens(original)]
        if variant.param:
            if value is None:
                return None
            hits = [i for i, w in enumerate(words) if w == str(value).lower()]
            if len(hits) != 1:
                return None
            words[hits[0]] = "{" + variant.param + "}"
        return clean_phrase(" ".join(words), variant)

    def learn(self, original, variant_id, value=None):
        """Remember the owner's wording for an action. False when it is not learnable."""
        if self.learned is None:
            return False
        phrase = self.template(original, variant_id, value)
        return bool(phrase) and self.learned.add(self.base[variant_id], phrase, self.base)


_MUTATING = frozenset({"service.start", "service.stop", "service.restart", "file.create", "directory.create"})
