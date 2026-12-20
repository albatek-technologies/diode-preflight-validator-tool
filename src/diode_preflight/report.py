"""Result model for preflight checks."""

from __future__ import annotations

import dataclasses
import enum
import json
from typing import Any, Optional


class Status(str, enum.Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


@dataclasses.dataclass
class CheckResult:
    check_id: str
    title: str
    status: Status
    detail: str = ""
    # Arbitrary structured data (measurements, expected/actual values, etc.)
    data: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = {
            "check_id": self.check_id,
            "title": self.title,
            "status": self.status.value,
            "detail": self.detail,
        }
        if self.data:
            d["data"] = self.data
        return d


@dataclasses.dataclass
class Report:
    results: list[CheckResult] = dataclasses.field(default_factory=list)

    def add(self, result: CheckResult) -> CheckResult:
        self.results.append(result)
        return result

    def passed(self, check_id: str, title: str, detail: str = "", **data: Any) -> CheckResult:
        return self.add(CheckResult(check_id, title, Status.PASS, detail, data))

    def failed(self, check_id: str, title: str, detail: str = "", **data: Any) -> CheckResult:
        return self.add(CheckResult(check_id, title, Status.FAIL, detail, data))

    def warned(self, check_id: str, title: str, detail: str = "", **data: Any) -> CheckResult:
        return self.add(CheckResult(check_id, title, Status.WARN, detail, data))

    def skipped(self, check_id: str, title: str, detail: str = "", **data: Any) -> CheckResult:
        return self.add(CheckResult(check_id, title, Status.SKIP, detail, data))

    # --- summary helpers -------------------------------------------------

    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Status}
        for r in self.results:
            c[r.status.value] += 1
        return c

    def has_failures(self) -> bool:
        return any(r.status is Status.FAIL for r in self.results)

    def has_warnings(self) -> bool:
        return any(r.status is Status.WARN for r in self.results)

    def exit_code(self, strict: bool = False) -> int:
        if self.has_failures():
            return 1
        if strict and self.has_warnings():
            return 1
        return 0

    def to_json(self, strict: bool = False) -> str:
        return json.dumps(
            {
                "results": [r.to_dict() for r in self.results],
                "summary": self.counts(),
                "overall": "FAIL" if self.exit_code(strict) else "PASS",
            },
            indent=2,
        )
