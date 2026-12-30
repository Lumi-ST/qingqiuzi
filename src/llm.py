"""OpenAI-compatible chat client with model fallback chain — stdlib only.

Works with any OpenAI-compatible endpoint. Retries per model on
429/5xx/timeouts, then falls through to the next model in the chain.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request

log = logging.getLogger("llm")


class LLMError(Exception):
    pass


class LLMAuthError(LLMError):
    pass


class LLMModelMissing(LLMError):
    """模型不在网关上（404 / 400-model-not-found）：重试无意义，
    直接落回退链下一个——主炮随便换，零后悔。"""
    pass


def _content_to_text(content) -> str:
    """云端网关怪癖：content 有时是 block 列表
    ([{"type":"text","text":...}, ...]) 而非字符串——拍平成文本。"""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for c in content:
            if isinstance(c, dict):
                out.append(str(c.get("text") or c.get("content") or ""))
            else:
                out.append(str(c))
        return "".join(out)
    return str(content or "")


def _simplify_tools(tools: list) -> list:
    """把工具 schema 裁剪到最保守的形状（只留原始类型参数）。

    有些网关/代理对嵌套 object 参数校验苛刻（400），降级路径：
    full schema -> simple schema -> no tools。
    """
    out = []
    for t in tools:
        fn = dict(t.get("function", {}))
        params = dict(fn.get("parameters", {}))
        props = params.get("properties", {})
        kept = {k: v for k, v in props.items()
                if isinstance(v, dict)
                and v.get("type") in ("string", "integer", "number", "boolean")}
        params["properties"] = kept
        req = [r for r in (params.get("required") or []) if r in kept]
        if req:
            params["required"] = req
        else:
            params.pop("required", None)
        fn["parameters"] = params
        out.append({"type": t.get("type", "function"), "function": fn})
    return out


class LLMClient:
    def __init__(self, api_base: str, api_key: str, models: list,
                 timeout: int = 180, retries_per_model: int = 2):
        self.api_base = api_base.rstrip("/")
        self.api_key = api_key
        self.models = list(models)
        self.timeout = timeout
        self.retries_per_model = retries_per_model
        self.calls = 0
        self.failures = 0
        # tools schema 被网关 400 拒后降级为纯文本的次数：
        # 若此值 == calls，说明模型全程没见过工具（0 flag 的头号嫌疑）
        self.no_tools_fallbacks = 0
        # 降级次数（先试简化 schema，再试纯文本）
        self.simple_tools_fallbacks = 0
        # finish_reason=length：响应被 max_tokens 截断（思考型模型
        # 把预算耗在推理上时，tool call 会被拦腰切断）
        self.truncated = 0
        # 最近一次成功应答的模型名（preflight/summary 判读用：
        # 主炮换没换、回退链实际落在谁身上，stdout 直接可见）
        self.last_model = ""
        # Token 记账（文章教训：token 量本身就是评审维度——
        # 2.7 亿 token 换 89.78 分。没有这个数，"每题烧多少 token 换几分"
        # 永远只能猜）。按模型分账：flash 主炮 vs max 升级各烧多少一目了然。
        self.tokens_in = 0
        self.tokens_out = 0
        self.tokens_by_model: dict = {}   # model -> [tokens_in, tokens_out]

    # ------------------------------------------------------------------
    def _accumulate_usage(self, model: str, body: dict) -> None:
        """把网关返回的 usage 记进总账与按模型分账（缺字段就当 0，不炸）。"""
        usage = body.get("usage") or {}
        if not usage:
            return
        tin = usage.get("prompt_tokens") or usage.get("input_tokens") or 0
        tout = usage.get("completion_tokens") or usage.get("output_tokens") or 0
        try:
            tin, tout = int(tin), int(tout)
        except (TypeError, ValueError):
            return
        self.tokens_in += tin
        self.tokens_out += tout
        rec = self.tokens_by_model.setdefault(model, [0, 0])
        rec[0] += tin
        rec[1] += tout

    def chat(self, messages: list, tools: list | None = None,
             temperature: float = 0.2, max_tokens: int = 8192,
             model: str = "", timeout: float = 0.0,
             deadline_ts: float = 0.0) -> dict:
        """Return the assistant message dict: {role, content, tool_calls?}.

        model: 单次调用的升级覆盖（多通道轮询的 CTF 化简版）——非空时
        该模型插到回退链最前优先尝试，配置链整体仍作为兜底。

        timeout / deadline_ts（第八十轮审计③）：单次尝试的超时 =
        min(self.timeout, timeout)；deadline_ts 过后不再重试本模型、
        也不再落下一模型——d-04 的 LLM 链挂 4 分钟（180s×3）watchdog
        杀不到，就是没把本题剩余时间传进来。
        """
        if not self.models:
            raise LLMError("no models configured")
        chain = list(self.models)
        if model:
            # 专家 review（三轮）：覆盖模型已在链中但不在首位时也要置顶——
            # "单次升级覆盖"的语义就是这一跳优先用它，链整体仍作兜底。
            # 旧码 `model not in chain` 才插队，已配置过的升级模型反而排不上。
            if model in chain:
                chain.remove(model)
            chain.insert(0, model)
        last_err: Exception | None = None
        for mdl in chain:
            # 第八十轮审计③：deadline 已过——下一模型也不试了。
            if deadline_ts and time.time() >= deadline_ts:
                log.warning("deadline passed; not trying model=%s", mdl)
                break
            for attempt in range(1, self.retries_per_model + 2):
                if deadline_ts and time.time() >= deadline_ts:
                    break   # 本模型的重试也停
                eff_timeout = (min(self.timeout, timeout)
                               if timeout and timeout > 0 else self.timeout)
                try:
                    resp = self._chat_once(mdl, messages, tools, temperature,
                                           max_tokens, timeout=eff_timeout)
                    self.last_model = mdl
                    return resp
                except LLMAuthError:
                    raise
                except LLMModelMissing as e:
                    last_err = e
                    log.warning("model=%s unavailable (%s); next model",
                                mdl, str(e)[:120])
                    break
                except LLMError as e:
                    last_err = e
                    self.failures += 1
                    wait = min(30.0, 3.0 * attempt)
                    log.warning("model=%s attempt=%d failed: %s; retry in %.0fs",
                                mdl, attempt, e, wait)
                    time.sleep(wait)
            log.warning("model=%s exhausted; falling back", mdl)
        raise LLMError(f"all models failed; last error: {last_err}")

    # ------------------------------------------------------------------
    def _chat_once(self, model: str, messages: list, tools: list | None,
                   temperature: float, max_tokens: int,
                   _schema: str = "full", _doubled: bool = False,
                   timeout: float = 0.0) -> dict:
        effective_tools = tools
        if tools and _schema == "simple":
            effective_tools = _simplify_tools(tools)
        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if effective_tools:
            payload["tools"] = effective_tools
            payload["tool_choice"] = "auto"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.api_base + "/chat/completions",
            data=data,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        self.calls += 1
        try:
            to = timeout if timeout and timeout > 0 else self.timeout
            with urllib.request.urlopen(req, timeout=to) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            raw = ""
            try:
                raw = e.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            if e.code in (401, 403):
                raise LLMAuthError(f"HTTP {e.code} auth rejected: {raw}")
            if e.code == 429 or e.code >= 500:
                raise LLMError(f"HTTP {e.code}: {raw}")
            low_raw = raw.lower()
            if e.code == 404 or (e.code == 400 and "model" in low_raw
                                 and ("not found" in low_raw
                                      or "not_found" in low_raw
                                      or "does not exist" in low_raw
                                      or "invalid" in low_raw)):
                raise LLMModelMissing(f"HTTP {e.code}: {raw}")
            # 400 etc. — often model-specific (context too long, schema too
            # fancy for the gateway). Ladder: full schema -> simple schema
            # (primitives only) -> no tools at all.
            if effective_tools and e.code == 400:
                if _schema == "full":
                    self.simple_tools_fallbacks += 1
                    log.warning("model=%s 400 with full tools; retrying with "
                                "simplified schema: %s", model, raw)
                    return self._chat_once(model, messages, tools, temperature,
                                           max_tokens, _schema="simple",
                                           timeout=timeout)
                self.no_tools_fallbacks += 1
                log.warning("model=%s 400 even with simple tools; retrying "
                            "without tools: %s", model, raw)
                return self._chat_once_no_tools(model, messages, temperature,
                                                max_tokens, timeout=timeout)
            raise LLMError(f"HTTP {e.code}: {raw}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise LLMError(f"transport: {type(e).__name__}: {e}")
        except json.JSONDecodeError as e:
            raise LLMError(f"bad JSON response: {e}")

        try:
            choice = body["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"unexpected response shape: {str(body)[:300]}")
        # 截断侦测：思考型模型可能把预算耗在推理上，tool call 被拦腰切断
        finish = (body["choices"][0] or {}).get("finish_reason") \
            if isinstance(body.get("choices"), list) and body["choices"] else None
        self._accumulate_usage(model, body)   # 每次尝试都计量（含被截断那次）
        if finish == "length":
            self.truncated += 1
            log.warning("model=%s response TRUNCATED (finish_reason=length); "
                        "tool call may be cut off mid-JSON", model)
            # 缺陷 #11：推理模型把 max_tokens 耗在 reasoning 上，
            # tool call 被拦腰切断（他们实测约 1/3 概率）。翻倍自动重试一次。
            if not _doubled and max_tokens < 16384:
                return self._chat_once(model, messages, tools, temperature,
                                       max_tokens * 2, _schema=_schema,
                                       _doubled=True, timeout=timeout)
        msg = {
            "role": "assistant",
            "content": _content_to_text(choice.get("content")),
        }
        if choice.get("tool_calls"):
            msg["tool_calls"] = choice["tool_calls"]
        return msg

    def _chat_once_no_tools(self, model: str, messages: list,
                            temperature: float, max_tokens: int,
                            _doubled: bool = False,
                            timeout: float = 0.0) -> dict:
        # 专家 review（三轮）：无工具降级路径原先不计数，summary 的 calls
        # 在网关不支持 tools 时系统性偏小。与 _chat_once 同口径计一次。
        self.calls += 1
        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.api_base + "/chat/completions",
            data=data,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            to = timeout if timeout and timeout > 0 else self.timeout
            with urllib.request.urlopen(req, timeout=to) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
            choice = body["choices"][0]["message"]
            self._accumulate_usage(model, body)
            finish = (body["choices"][0] or {}).get("finish_reason") \
                if isinstance(body.get("choices"), list) and body["choices"] else None
            if finish == "length":
                self.truncated += 1
                if not _doubled and max_tokens < 16384:
                    return self._chat_once_no_tools(model, messages,
                                                    temperature, max_tokens * 2,
                                                    _doubled=True,
                                                    timeout=timeout)
            return {"role": "assistant",
                    "content": _content_to_text(choice.get("content"))}
        except Exception as e:  # noqa: BLE001
            raise LLMError(f"no-tools retry failed: {e}")
