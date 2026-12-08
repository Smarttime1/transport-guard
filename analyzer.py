"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_NUMBER = re.compile(r"[0-9]{1,18}\Z", re.ASCII)

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _hsts(headers, context):
    result = []
    scheme = context.get("scheme")
    if scheme not in (None, "http", "https"):
        raise ValueError("الحقل scheme يجب أن يكون http أو https.")
    if scheme == "http":
        _add(result, "medium", "هذه العينة عبر HTTP؛ المتصفح يتجاهل HSTS المرسلة فوق HTTP.",
             "حلل الرد المحفوظ من HTTPS للتحقق من السياسة الفعليّة.")
    fields = headers.get("strict-transport-security", [])
    if not fields:
        _add(result, "info" if scheme != "https" else "medium", "ترويسة HSTS غير موجودة في العينة.")
        return _result("فرض HTTPS", result, max_age_seconds=None)
    if len(fields) != 1:
        _add(result, "medium", "ترويسة HSTS مكررة؛ المطلوب ضبط ترويسة واحدة.")
    age_fields = []
    flags = set()
    for field in fields[0].split(";"):
        name, sep, value = field.strip().partition("=")
        name = name.strip().lower()
        if name == "max-age":
            age_fields.append(value.strip() if sep else "")
        elif name in ("includesubdomains", "preload") and not sep:
            flags.add(name)
    valid_age = len(age_fields) == 1 and _NUMBER.fullmatch(age_fields[0])
    age = int(age_fields[0]) if valid_age else None
    if age is None:
        _add(result, "medium", "قيمة max-age مفقودة أو غير صالحة أو مكررة.")
    elif age == 0:
        _add(result, "medium", "max-age=0 يوقف سياسة HSTS بعد استقبالها عبر HTTPS.")
    elif age < 15552000:
        _add(result, "low", "مدة فرض HTTPS أقل من ستة أشهر تقريباً.",
             "قد تكون مناسبة كتطبيق تدريجي؛ راجعها عند استقرار HTTPS.")
    if "preload" in flags and (age is None or age < 31536000 or "includesubdomains" not in flags):
        _add(result, "low", "خيار preload موجود لكن إعدادات المدة والنطاق لا تتسق معه.")
    return _result("فرض HTTPS", result, max_age_seconds=age, includes_subdomains="includesubdomains" in flags, preload_flag="preload" in flags)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _hsts(*_parse(text))
