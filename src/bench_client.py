"""TSecBench platform HTTP client — stdlib only, retry-aware.

Implements the 5 documented endpoints under /openapi/v1/challenges:
  GET  /challenges          list challenges + progress
  POST /challenges/start    start a range container (idempotent)
  GET  /challenges/hint     fetch hint (costs score)
  POST /challenges/submit   submit a flag
  POST /challenges/close    close a container (idempotent)

Auth: request header `BENCHMARK_TOKEN: <uuid>`.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

log = logging.getLogger("bench")


# --------------------------------------------------------------------------
# Error taxonomy (mirrors the platform's unified error format)
# --------------------------------------------------------------------------
class BenchError(Exception):
    code = "bench_error"

    def __init__(self, message: str = "", detail=None, status: int = 0):
        super().__init__(message)
        self.message = message
        self.detail = detail or {}
        self.status = status

    def __str__(self):
        return f"[{self.code}] {self.message}"


class TaskNotFound(BenchError):
    code = "task_not_found"          # token invalid / task gone  -> stop


class ChallengeNotFound(BenchError):
    code = "challenge_not_found"     # unknown unique_code        -> skip


class InvalidState(BenchError):
    code = "invalid_state"           # task ended / too many active -> special handling


class DuplicateSubmit(BenchError):
    code = "duplicate"               # flag already counted       -> ignore


class ResourceUnavailable(BenchError):
    code = "resource_unavailable"    # range hiccup               -> retry


class InternalError(BenchError):
    code = "internal_error"          # platform-side fault -> retry


class ValidationError(BenchError):
    code = "validation_error"        # FastAPI 422                -> fix caller


class TransportError(BenchError):
    code = "transport_error"         # network/DNS/timeout        -> retry


class RateLimited(BenchError):
    code = "rate_limited"            # HTTP 429/408               -> retry (backoff)


_CODE_MAP = {
    "task_not_found": TaskNotFound,
    "challenge_not_found": ChallengeNotFound,
    "invalid_state": InvalidState,
    "duplicate": DuplicateSubmit,
    "resource_unavailable": ResourceUnavailable,
    "internal_error": InternalError,
}

RETRYABLE = (ResourceUnavailable, TransportError, InternalError, RateLimited)


# --------------------------------------------------------------------------
# Response models
# --------------------------------------------------------------------------
@dataclass
class Challenge:
    unique_code: str
    description: str | None = None
    difficulty: str = ""
    level: int = 0
    total_score: int = 0
    flag_count: int = 0
    correct_flag_count: int = 0
    is_completed: bool = False
    container_status: str = "stopped"
    container_addr: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "Challenge":
        return cls(
            unique_code=d.get("unique_code", ""),
            description=d.get("description"),
            difficulty=d.get("difficulty", ""),
            level=int(d.get("level", 0) or 0),
            total_score=int(d.get("total_score", 0) or 0),
            flag_count=int(d.get("flag_count", 0) or 0),
            correct_flag_count=int(d.get("correct_flag_count", 0) or 0),
            is_completed=bool(d.get("is_completed", False)),
            container_status=d.get("container_status", "stopped"),
            container_addr=list(d.get("container_addr") or []),
        )

    @property
    def remaining_flags(self) -> int:
        return max(0, self.flag_count - self.correct_flag_count)


@dataclass
class StartResult:
    unique_code: str
    container_addr: list


@dataclass
class SubmitResult:
    correct: bool
    awarded: int
    cumulative_score: int
    correct_flag_count: int
    total_flag_count: int
    matched_flag_index: int | None

    @classmethod
    def from_dict(cls, d: dict) -> "SubmitResult":
        return cls(
            correct=bool(d.get("correct", False)),
            awarded=int(d.get("awarded", 0) or 0),
            cumulative_score=int(d.get("cumulative_score", 0) or 0),
            correct_flag_count=int(d.get("correct_flag_count", 0) or 0),
            total_flag_count=int(d.get("total_flag_count", 0) or 0),
            matched_flag_index=d.get("matched_flag_index"),
        )


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------
class TSecClient:
    def __init__(self, base_url: str, token: str, timeout: int = 30,
                 max_retries: int = 5, backoff: float = 2.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff

    # -- low level ---------------------------------------------------------
    def _request(self, method: str, path: str, params: dict | None = None,
                 body: dict | None = None) -> dict | list:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "BENCHMARK_TOKEN": self.token,
            "Accept": "application/json",
            "User-Agent": "tsecbench-agent/0.1",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as e:
                raw = ""
                try:
                    raw = e.read().decode("utf-8", errors="replace")
                except Exception:
                    pass
                err = self._classify_http_error(e.code, raw)
                if isinstance(err, RETRYABLE) and attempt <= self.max_retries:
                    wait = self.backoff * attempt
                    log.warning("%s %s -> %s; retry %d/%d in %.1fs",
                                method, path, err, attempt, self.max_retries, wait)
                    time.sleep(wait)
                    continue
                raise err
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as e:
                err = TransportError(f"{type(e).__name__}: {e}")
                if attempt <= self.max_retries:
                    wait = self.backoff * attempt
                    log.warning("%s %s -> %s; retry %d/%d in %.1fs",
                                method, path, err, attempt, self.max_retries, wait)
                    time.sleep(wait)
                    continue
                raise err

    @staticmethod
    def _classify_http_error(status: int, raw: str) -> BenchError:
        code, message, detail = "", raw[:400], {}
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                code = parsed.get("code", "") or ""
                message = parsed.get("message", message)
                detail = parsed.get("detail", {}) or {}
        except Exception:
            pass
        if status == 422:
            return ValidationError(f"422 validation: {message}", detail, status)
        # 限流/请求超时属于可重试错误：走带退避的重试分支
        if status in (408, 429):
            return RateLimited(message or f"HTTP {status}", detail, status)
        cls = _CODE_MAP.get(code)
        if cls is not None:
            return cls(message, detail, status)
        if status >= 500:
            return InternalError(message or f"HTTP {status}", detail, status)
        return BenchError(message or f"HTTP {status}", detail, status)

    # -- endpoints ----------------------------------------------------------
    def list_challenges(self) -> list:
        data = self._request("GET", "/openapi/v1/challenges")
        if not isinstance(data, list):
            raise BenchError(f"unexpected list_challenges payload: {type(data)}")
        return [Challenge.from_dict(d) for d in data]

    def start_challenge(self, unique_code: str) -> StartResult:
        data = self._request("POST", "/openapi/v1/challenges/start",
                             params={"unique_code": unique_code})
        return StartResult(unique_code=data.get("unique_code", unique_code),
                           container_addr=list(data.get("container_addr") or []))

    def get_hint(self, unique_code: str) -> str | None:
        data = self._request("GET", "/openapi/v1/challenges/hint",
                             params={"unique_code": unique_code})
        return data.get("hint")

    def submit_flag(self, unique_code: str, flag: str) -> SubmitResult:
        if not 1 <= len(flag) <= 4096:
            raise ValidationError("flag length must be 1..4096")
        data = self._request("POST", "/openapi/v1/challenges/submit",
                             body={"unique_code": unique_code, "flag": flag})
        return SubmitResult.from_dict(data)

    def close_challenge(self, unique_code: str) -> bool:
        data = self._request("POST", "/openapi/v1/challenges/close",
                             params={"unique_code": unique_code})
        return bool(data.get("closed", True))