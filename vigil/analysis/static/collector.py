"""Collects findings and decoded payloads from all analyzers, with de-duplication."""
from __future__ import annotations

from collections import Counter
from typing import Callable

from ...models import DecodedPayload, Finding
from .. import rules

MAX_PER_RULE_PER_FILE = 4
MAX_DEPTH = 3


class Collector:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.decoded: list[DecodedPayload] = []
        self._seen: set[tuple] = set()
        self._per: Counter = Counter()
        self.flagged_files: set[str] = set()
        # set by the engine: analyze(path_label, text, lang, context, depth)
        self.recurse: Callable[[str, str, str, str, int], None] | None = None

    def add(self, f: Finding) -> None:
        k = (f.rule, f.file, f.line) if f.line is not None else (f.rule, f.file, f.evidence.get("target"), f.evidence.get("detail"))
        if k in self._seen:
            return
        per_key = (f.rule, f.file)
        self._per[per_key] += 1
        if self._per[per_key] > MAX_PER_RULE_PER_FILE:
            # fold extra hits into the first one
            for existing in self.findings:
                if (existing.rule, existing.file) == per_key:
                    existing.evidence["more"] = existing.evidence.get("more", 0) + 1
                    break
            return
        self._seen.add(k)
        self.findings.append(f)
        if f.file and f.severity.rank >= 2:
            self.flagged_files.add(f.file.split(" -> ")[0])

    def hit(self, rule_id: str, context: str, file: str, line: int | None = None, snippet: str | None = None,
            confidence: float = 0.75, **evidence) -> None:
        sev = evidence.pop("severity", None)
        title = evidence.pop("title", None)
        cap = evidence.pop("cap", None)
        if cap is not None:  # lower (never raise) the rule's severity for this context
            default = sev or rules.RULES[rule_id].severity(context)
            sev = cap if cap.rank < default.rank else default
        self.add(rules.make(rule_id, context, file=file, line=line, snippet=snippet, confidence=confidence,
                            severity=sev, title=title, evidence={k: v for k, v in evidence.items() if v is not None}))

    def payload(self, file: str, line: int | None, how: str, data: bytes, context: str, depth: int) -> None:
        text = data.decode("utf-8", errors="replace")
        self.decoded.append(DecodedPayload(file=file, line=line, encoding=how, preview=text[:1500], size=len(data)))
        self.hit("PAYLOAD-DECODED", context, file, line, snippet=text[:160].replace("\n", " "), confidence=0.8,
                 encoding=how, size=len(data))
        if self.recurse and depth < MAX_DEPTH:
            from ..patterns import guess_language, looks_like_code
            if looks_like_code(text):
                self.recurse(f"{file} -> decoded@L{line}", text, guess_language(text), context, depth + 1)
