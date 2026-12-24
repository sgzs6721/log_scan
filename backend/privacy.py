"""Apply the same redaction before indexing, display and model input."""
import json
import re

private = r'password|passwd|pwd|secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|token|api[_-]?key|session(?:id)?|authorization|cookie|set-cookie|x-api-key|身份证|手机号|headers?|(?:request|response)?body|payload|query(?:string)?'
sensitive = re.compile(r'''(?ix)(["']?\b(?:'''+private+r''')["']?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\r\n]+)''')
private_key = re.compile(private, re.I)
credentials = re.compile(r'(?i)bearer\s+\S+|sk-[\w-]{8,}|(?:orbit|adv)_[\w-]{43}|[\w.+-]{1,128}@[\w.-]{1,255}\.\w+|(?<!\d)1[3-9]\d{9}(?!\d)|\b\d{17}[\dX]\b|(?<=://)[^/\s]+:[^/\s]+@')
path_secret = re.compile(r'(?i)(/(?:tokens?|reset-password|invite|secrets?|api-keys?)/)[^/\s?#"]+')


def clean(value):
    value = sensitive.sub(r'\1***',value)
    value = credentials.sub('***',value)
    value = path_secret.sub(r'\1***',value)
    return re.sub(r'(?<=\?)[^\s"]+', '***', value)


def redact(value):
    if isinstance(value,dict):
        return {clean(k):'***' if private_key.fullmatch(k) else redact(v) for k,v in value.items()}
    if isinstance(value,list):
        return [redact(v) for v in value]
    return clean(value) if isinstance(value,str) else value


def mask(s):
    if s.lstrip().startswith(('{','[')):
        try:
            return json.dumps(redact(json.loads(s)), ensure_ascii=False, separators=(',',':'))
        except (ValueError, RecursionError):
            pass
    return clean(s)
