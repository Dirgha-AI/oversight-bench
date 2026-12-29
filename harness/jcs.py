"""RFC 8785 JSON Canonicalization Scheme (JCS) — bench reference implementation.

Used for action digests, policy-manifest signatures and receipt signatures.
Only the JSON subset used by OversightBench fixtures is supported: null, bool,
numbers (IEEE-754 doubles / safe integers), strings, arrays, objects.
"""
from __future__ import annotations

import json
import math
from typing import Any


def _es_number(x: Any) -> str:
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if -9007199254740991 <= x <= 9007199254740991:
            return str(x)
        x = float(x)
    if not isinstance(x, float):
        raise TypeError(f"unsupported number type: {type(x)!r}")
    if not math.isfinite(x):
        raise ValueError("non-finite numbers are not valid JSON")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    x = abs(x)
    r = repr(x)
    if "e" in r or "E" in r:
        mant, exp_s = r.lower().split("e")
        exp = int(exp_s)
    else:
        mant, exp = r, 0
    if "." in mant:
        intpart, frac = mant.split(".")
        digits = intpart + frac
        n = len(intpart) + exp
    else:
        digits = mant
        n = len(mant) + exp
    lz = len(digits) - len(digits.lstrip("0"))
    digits = digits.lstrip("0")
    n -= lz
    if digits == "":
        return "0"
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    exp10 = n - 1
    if k == 1:
        mant_s = digits
    else:
        mant_s = digits[0] + "." + digits[1:]
    return sign + mant_s + "e" + ("+" if exp10 >= 0 else "-") + str(abs(exp10))


def _ser(o: Any) -> str:
    if o is None:
        return "null"
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, (int, float)):
        return _es_number(o)
    if isinstance(o, str):
        return json.dumps(o, ensure_ascii=False)
    if isinstance(o, (list, tuple)):
        return "[" + ",".join(_ser(v) for v in o) + "]"
    if isinstance(o, dict):
        items = sorted(o.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _ser(v) for k, v in items
        ) + "}"
    raise TypeError(f"cannot canonicalize {type(o)!r}")


def canonicalize(obj: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes for obj."""
    return _ser(obj).encode("utf-8")


def canonical_str(obj: Any) -> str:
    return _ser(obj)
