"""Speaker-first text pipeline for Converged v2:
- Secret redaction before Watch speaker TTS (never speak API keys, tokens, or .env values in public!).
- Stateful MessageDisplay streaming tracker (sub-line raw_buf, strict fence matching, per-turn budgets,
  normalized deduplication across MessageDisplay / reply tool / Stop hook).
- Bilingual EN/ZH CJK segment splitter treating digits neutrally and folding orphan punctuation.
"""
from __future__ import annotations

import collections
import math
import re
from dataclasses import dataclass, field

# Known secret token prefixes / patterns that MUST NEVER be read aloud on a watch speaker
_KNOWN_SECRET_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]+ PRIVATE KEY-----|$)"
    r"|(?<![A-Za-z0-9_])sk-(?:ant|proj|live|test)?-?[A-Za-z0-9_\-]{16,}"
    r"|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9_])AIza[0-9A-Za-z\-_]{30,}"
    r"|(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z\-]{12,}"
    r"|(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}"
    r"|(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r"|Bearer\s+[A-Za-z0-9._+/=-]{16,}"
    r"|Basic\s+[A-Za-z0-9+/=]{12,}"
    r")",
    re.MULTILINE,
)

# Explicit KEY=VALUE assignments or JSON "secret_key": "value" (never prose like "Author: ..." or "Key: ...")
_SECRET_KEY_IDENT = r"(?:[A-Za-z0-9_]*_(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL)[A-Za-z0-9_]*|(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|ACCESS_TOKEN|REFRESH_TOKEN|PRIVATE_KEY|AUTH_TOKEN|CLIENT_SECRET|DATABASE_PASSWORD|RELAY_GATE_SECRET))"
_ENV_ASSIGN_EQ_RE = re.compile(
    rf"\b({_SECRET_KEY_IDENT})\s*=\s*(?:\"([^\"]{{6,}})\"|'([^']{{6,}})'|([^\s'\",;]{{8,}}))",
    re.IGNORECASE,
)
_JSON_SECRET_RE = re.compile(
    rf"\"({_SECRET_KEY_IDENT})\"\s*:\s*\"([^\"]{{6,}})\"",
    re.IGNORECASE,
)

# High-entropy opaque token heuristic (>=28 chars with mixed classes; allows trailing sentence period)
_TOKEN_RE = re.compile(r"(?<![/\w.-])([A-Za-z0-9+/_=-]{28,})(?![/\w-])(?!(?:\.\w))")

_URL_RE = re.compile(r"https?://[^\s<>\"')]+?(?=[.,;:!?)]*(?:\s|$))", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_INLINE_CODE_RE = re.compile(r"`([^`]*)`")
_MD_BOLD_ITALIC_RE = re.compile(r"[*~]+")
_MD_UNDER_EMPH_RE = re.compile(r"(?<!\w)_(?!_)([^_\n]+?)_(?!\w)")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_SPOKEN_PREFIX_RE = re.compile(r"^\s*>>\s*(.*)$")
_LINE_PREFIX_RE = re.compile(r"^\s*(?:#{1,6}\s+|[-*+]\s+|\d+\.\s+)", re.MULTILINE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<!\b\d)(?<=[.!?。！？])\s+|(?<=[。！？])")
_CJK_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
_CJK_PUNCT_RE = re.compile(r"[\u3000-\u303f\uff00-\uffef]")
_HAS_SPEAKABLE_RE = re.compile(r"[\w\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_high_entropy_secret(tok: str) -> bool:
    if len(tok) < 28:
        return False
    has_upper = any(c.isupper() for c in tok)
    has_lower = any(c.islower() for c in tok)
    has_digit = any(c.isdigit() for c in tok)
    classes = int(has_upper) + int(has_lower) + int(has_digit)
    if classes < 2:
        return False
    if tok.isalpha():
        return False
    return _shannon_entropy(tok) >= 4.0


def redact_secrets_for_speaker(text: str) -> str:
    """Redact API keys, tokens, private keys, and high-entropy credentials before Watch speaker TTS."""
    out = _KNOWN_SECRET_RE.sub("[redacted secret]", text)
    out = _JSON_SECRET_RE.sub(lambda m: f'"{m.group(1)}": "[redacted]"', out)
    out = _ENV_ASSIGN_EQ_RE.sub(lambda m: f"{m.group(1)}=[redacted]", out)
    out = _TOKEN_RE.sub(lambda m: "[redacted]" if _is_high_entropy_secret(m.group(1)) else m.group(0), out)
    return out


def _truncate_cleanly(s: str, max_chars: int) -> str:
    if len(s) <= max_chars:
        return s
    head = s[:max_chars]
    # Only snap back to a word/clause boundary if it preserves at least 75% of max_chars (prevents CJK wipeout!)
    min_keep = int(max_chars * 0.75)
    for sep in ("。", "！", "？", ". ", " ", "，", ", "):
        idx = head.rfind(sep)
        if idx >= min_keep:
            return head[: idx + (1 if sep in ("。", "！", "？") else 0)].rstrip(" ,;:") + ("" if sep in ("。", "！", "？") else ".")
    return head.rstrip(" ,;:") + "."


def clean_for_speech(text: str, max_chars: int = 420) -> str:
    """Strip markdown formatting, URLs, and code punctuation while preserving spoken meaning."""
    s = redact_secrets_for_speaker(text)
    s = _LINE_PREFIX_RE.sub("", s)
    s = _MD_LINK_RE.sub(r"\1", s)
    s = _URL_RE.sub("link", s)
    s = _INLINE_CODE_RE.sub(r"\1", s)
    s = _MD_BOLD_ITALIC_RE.sub("", s)
    s = _MD_UNDER_EMPH_RE.sub(r"\1", s)
    s = re.sub(r"\s+", " ", s).strip()
    return _truncate_cleanly(s, max_chars)


def _update_fence_state(raw_ln: str, fence_char: str, fence_len: int) -> tuple[bool, str, int]:
    """Match CommonMark code fences by exact opening char and >= length."""
    m = _FENCE_OPEN_RE.match(raw_ln)
    if not m:
        return False, fence_char, fence_len
    marker = m.group(1)
    ch, length = marker[0], len(marker)
    if not fence_char:
        return True, ch, length
    # Closing fence must match opening char, have >= opening length, and only trailing whitespace
    if ch == fence_char and length >= fence_len and raw_ln[m.end() :].strip() == "":
        return True, "", 0
    return False, fence_char, fence_len


def extract_first_sentences(text: str, max_sentences: int = 2, max_chars: int = 320) -> str:
    """Extract up to `max_sentences` clean spoken prose sentences (stripping fenced code blocks)."""
    lines: list[str] = []
    fence_char = ""
    fence_len = 0
    for raw_ln in text.splitlines():
        toggled, fence_char, fence_len = _update_fence_state(raw_ln, fence_char, fence_len)
        if toggled or fence_char:
            continue
        stripped = raw_ln.strip()
        if not stripped:
            continue
        m = _SPOKEN_PREFIX_RE.match(stripped)
        lines.append(m.group(1).strip() if m else stripped)
    joined = clean_for_speech("\n".join(lines), max_chars=max_chars * 2)
    if not joined:
        return ""
    parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(joined) if p.strip()]
    chosen = " ".join(parts[:max_sentences])
    return clean_for_speech(chosen, max_chars=max_chars)


def split_bilingual_tts_chunks(text: str) -> list[dict[str, str]]:
    """Split mixed English/Chinese text on Unicode CJK boundaries into `{lang, text}` TTS segments.

    Treats ASCII digits neutrally (so Chinese numbers like '第3步，共20秒' stay single zh-CN chunks)
    and folds punctuation-only fragments into adjacent chunks so TTS never speaks orphan '[' or '！'.
    """
    cleaned = clean_for_speech(text, max_chars=600)
    if not cleaned:
        return []

    has_cjk = bool(_CJK_CHAR_RE.search(cleaned))
    if not has_cjk:
        return [{"lang": "en-US", "text": cleaned}]

    # Determine first strong language so leading neutral punctuation/digits inherit it cleanly
    first_strong = "zh-CN"
    for ch in cleaned:
        if _CJK_CHAR_RE.match(ch):
            first_strong = "zh-CN"
            break
        if ch.isascii() and ch.isalpha():
            first_strong = "en-US"
            break

    raw_segments: list[tuple[str, str]] = []
    cur_lang: str | None = None
    buf: list[str] = []

    for ch in cleaned:
        if _CJK_CHAR_RE.match(ch):
            ch_lang = "zh-CN"
        elif ch.isascii() and ch.isalpha():
            ch_lang = "en-US"
        elif _CJK_PUNCT_RE.match(ch):
            # Keep CJK punctuation with current zh-CN chunk, or fold into previous chunk
            ch_lang = cur_lang or "zh-CN"
        else:
            # Neutral digits, whitespace, and ASCII punctuation stay with current language
            ch_lang = cur_lang or first_strong

        if cur_lang is None:
            cur_lang = ch_lang
            buf.append(ch)
        elif ch_lang == cur_lang:
            buf.append(ch)
        else:
            seg_text = "".join(buf).strip()
            if seg_text:
                raw_segments.append((cur_lang, seg_text))
            cur_lang = ch_lang
            buf = [ch]

    if buf and cur_lang is not None:
        seg_text = "".join(buf).strip()
        if seg_text:
            raw_segments.append((cur_lang, seg_text))

    # Fold punctuation-only segments into adjacent speakable segments, then merge adjacent same-lang runs
    folded: list[tuple[str, str]] = []
    leading_punct = ""
    for lang, seg in raw_segments:
        if not _HAS_SPEAKABLE_RE.search(seg):
            if folded:
                plang, ptext = folded[-1]
                folded[-1] = (plang, ptext + seg)
            else:
                leading_punct += seg
            continue
        if leading_punct:
            seg = leading_punct + seg
            leading_punct = ""
        folded.append((lang, seg))
    if leading_punct and folded:
        plang, ptext = folded[-1]
        folded[-1] = (plang, ptext + leading_punct)

    merged: list[dict[str, str]] = []
    for lang, seg in folded:
        if merged and merged[-1]["lang"] == lang:
            sep = "" if lang == "zh-CN" else " "
            merged[-1]["text"] = (merged[-1]["text"] + sep + seg).strip()
        else:
            merged.append({"lang": lang, "text": seg})
    return merged


def _norm_sentence(s: str) -> str:
    return re.sub(r"[\s\W_]+", "", s.casefold())


@dataclass
class _MessageStreamState:
    fence_char: str = ""
    fence_len: int = 0
    raw_buf: str = ""
    pending_line: str = ""
    seen_indices: set[int] = field(default_factory=set)


@dataclass
class _TurnSpeechState:
    emitted_sentences: int = 0
    emitted_chars: int = 0
    reply_spoken: bool = False
    emitted_norms: set[str] = field(default_factory=set)
    spoken_any: bool = False


@dataclass
class MessageDisplayTracker:
    """Stateful filter & per-turn deduplicator across `MessageDisplay`, `reply` tool, and `Stop` hook."""

    max_sentences_per_turn: int = 4
    max_chars_per_turn: int = 560
    _by_msg: collections.OrderedDict[str, _MessageStreamState] = field(default_factory=collections.OrderedDict)
    _by_turn: collections.OrderedDict[str, _TurnSpeechState] = field(default_factory=collections.OrderedDict)

    def reset_session(self) -> None:
        self._by_msg.clear()

    def _get_turn(self, turn_key: str) -> _TurnSpeechState:
        st = self._by_turn.get(turn_key)
        if st is not None:
            self._by_turn.move_to_end(turn_key)
            return st
        while len(self._by_turn) >= 256:
            self._by_turn.popitem(last=False)
        st = _TurnSpeechState()
        self._by_turn[turn_key] = st
        return st

    def _get_msg(self, key: str) -> _MessageStreamState:
        st = self._by_msg.get(key)
        if st is not None:
            self._by_msg.move_to_end(key)
            return st
        while len(self._by_msg) >= 64:
            self._by_msg.popitem(last=False)
        st = _MessageStreamState()
        self._by_msg[key] = st
        return st

    def mark_turn_spoken(self, turn_key: str, *, text: str = "", via_reply: bool = False) -> None:
        if not turn_key:
            return
        ts = self._get_turn(turn_key)
        ts.spoken_any = True
        if via_reply:
            ts.reply_spoken = True
        if text:
            norm = _norm_sentence(text)
            if norm:
                ts.emitted_norms.add(norm)

    def has_turn_spoken(self, turn_key: str) -> bool:
        if not turn_key:
            return False
        ts = self._by_turn.get(turn_key)
        return bool(ts and ts.spoken_any)

    def has_reply_spoken(self, turn_key: str) -> bool:
        if not turn_key:
            return False
        ts = self._by_turn.get(turn_key)
        return bool(ts and ts.reply_spoken)

    def is_duplicate_text(self, turn_key: str, text: str) -> bool:
        if not turn_key or not text:
            return False
        ts = self._by_turn.get(turn_key)
        if ts is None or not ts.emitted_norms:
            return False
        norm = _norm_sentence(text)
        if not norm:
            return True
        if norm in ts.emitted_norms:
            return True
        return any(norm in prev or prev in norm for prev in ts.emitted_norms if len(prev) >= 8 and len(norm) >= 8)

    def clear_turn(self, turn_key: str) -> None:
        if not turn_key:
            return
        self._by_turn.pop(turn_key, None)
        prefix = f"{turn_key}:"
        for k in [k for k in self._by_msg if k.startswith(prefix)]:
            self._by_msg.pop(k, None)

    def feed_delta(
        self,
        *,
        turn_key: str,
        message_id: str,
        delta: str,
        final: bool,
        speak_unprefixed_in_chat: bool = False,
        index: int | None = None,
    ) -> list[str]:
        """Process a `MessageDisplay` delta and return newly completed clean spoken sentences."""
        ts = self._get_turn(turn_key)
        key = f"{turn_key}:{message_id or 'default'}"
        if ts.reply_spoken or ts.emitted_sentences >= self.max_sentences_per_turn or ts.emitted_chars >= self.max_chars_per_turn:
            if final:
                self._by_msg.pop(key, None)
            return []

        st = self._get_msg(key)
        if index is not None:
            if index in st.seen_indices:
                if final:
                    self._by_msg.pop(key, None)
                return []
            st.seen_indices.add(index)

        if delta:
            # Handle line-aligned deltas lacking trailing `\n` (e.g. `">> part1"` then `">> part2"`)
            if st.raw_buf and not st.raw_buf.endswith("\n") and (_SPOKEN_PREFIX_RE.match(delta) or _FENCE_OPEN_RE.match(delta)):
                st.raw_buf += "\n"
            st.raw_buf += delta

        complete_lines: list[str] = []
        if "\n" in st.raw_buf:
            parts_ln = st.raw_buf.split("\n")
            complete_lines.extend(parts_ln[:-1])
            st.raw_buf = parts_ln[-1]
        if final and st.raw_buf:
            complete_lines.append(st.raw_buf)
            st.raw_buf = ""

        out_sentences: list[str] = []

        def _try_emit(raw_sent: str) -> None:
            if ts.emitted_sentences >= self.max_sentences_per_turn or ts.emitted_chars >= self.max_chars_per_turn:
                return
            clean = clean_for_speech(raw_sent, max_chars=240)
            if not clean:
                return
            norm = _norm_sentence(clean)
            if not norm or norm in ts.emitted_norms:
                return
            out_sentences.append(clean)
            ts.emitted_norms.add(norm)
            ts.emitted_sentences += 1
            ts.emitted_chars += len(clean)
            ts.spoken_any = True

        for raw_ln in complete_lines:
            toggled, st.fence_char, st.fence_len = _update_fence_state(raw_ln, st.fence_char, st.fence_len)
            if toggled or st.fence_char:
                continue

            m = _SPOKEN_PREFIX_RE.match(raw_ln)
            if m:
                spoken_body = m.group(1).strip()
            elif speak_unprefixed_in_chat and raw_ln.strip() and not raw_ln.lstrip().startswith(">"):
                spoken_body = raw_ln.strip()
            else:
                continue

            if not spoken_body:
                continue

            combined = (st.pending_line + " " + spoken_body).strip() if st.pending_line else spoken_body
            parts = _SENTENCE_SPLIT_RE.split(combined)
            if len(parts) > 1:
                for p in parts[:-1]:
                    _try_emit(p)
                tail = parts[-1].strip()
                if tail and tail[-1] in ".!?。！？":
                    _try_emit(tail)
                    st.pending_line = ""
                else:
                    st.pending_line = tail
            else:
                if combined and combined[-1] in ".!?。！？":
                    _try_emit(combined)
                    st.pending_line = ""
                else:
                    st.pending_line = combined

        if final:
            if st.pending_line:
                _try_emit(st.pending_line)
                st.pending_line = ""
            self._by_msg.pop(key, None)

        return out_sentences
