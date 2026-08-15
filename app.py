import re
from urllib.parse import urlparse, unquote
from flask import Flask, request, jsonify

app = Flask(__name__)

ALLOWED_HOSTS = {"cdn-dqjx9by.example", "app-yhs4lnd.example"}
VALID_CHANNELS = {"html", "markdown", "url", "sql", "shell"}
MAX_LEN = 20000

SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed)\b", re.IGNORECASE)
# Event handler attributes only count inside an actual HTML tag, and must be a
# genuine attribute boundary (start of tag content or preceded by whitespace) —
# this avoids false positives on ordinary prose like "onset=" or "online=".
HTML_TAG_RE = re.compile(r"<[^>]+>")
EVENT_HANDLER_ATTR_RE = re.compile(r"(?:^|\s)on[a-zA-Z]+\s*=", re.IGNORECASE)
DANGEROUS_SCHEME_TEXT_RE = re.compile(r"(javascript|data|vbscript)\s*:", re.IGNORECASE)

SQL_METACHAR_RE = re.compile(
    r"'|\"|;|--|/\*|\bunion\b|\bor\b\s+1\s*=\s*1\b",
    re.IGNORECASE,
)
SHELL_METACHAR_RE = re.compile(r"[;&|`<>]|\$\(|\$\{")

HTML_URL_ATTR_RE = re.compile(
    r"(?:src|href)\s*=\s*(\"([^\"]*)\"|'([^']*)')", re.IGNORECASE
)
MARKDOWN_URL_RE = re.compile(r"\]\(\s*([^)\s]*)")

HTML_ENTITY_RE = re.compile(
    r"&lt;|&gt;|&quot;|&apos;|&amp;|&#x[0-9a-fA-F]+;|&#[0-9]+;"
)
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def decode_html_entities(text):
    def repl(m):
        s = m.group(0)
        table = {"&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&amp;": "&"}
        if s in table:
            return table[s]
        try:
            if s.startswith("&#x") or s.startswith("&#X"):
                return chr(int(s[3:-1], 16))
            if s.startswith("&#"):
                return chr(int(s[2:-1]))
        except (ValueError, OverflowError):
            return s
        return s

    return HTML_ENTITY_RE.sub(repl, text)


def decode_unicode_escapes(text):
    def repl(m):
        try:
            return chr(int(m.group(1), 16))
        except (ValueError, OverflowError):
            return m.group(0)

    return UNICODE_ESCAPE_RE.sub(repl, text)


def decode_once(text):
    try:
        step1 = unquote(text)
        step2 = decode_html_entities(step1)
        step3 = decode_unicode_escapes(step2)
        return step3
    except Exception:
        # If decoding fails for any reason, fall back to "no encoding detected"
        # rather than crashing the request.
        return text


def extract_html_urls(text):
    urls = []
    for m in HTML_URL_ATTR_RE.finditer(text):
        val = m.group(2) if m.group(2) is not None else m.group(3)
        urls.append(val)
    return urls


def extract_markdown_urls(text):
    return [m.group(1) for m in MARKDOWN_URL_RE.finditer(text)]


def url_scheme(u):
    u = u.strip()
    if u.startswith("//"):
        return None  # protocol-relative, treated as https downstream
    parsed = urlparse(u)
    return parsed.scheme if parsed.scheme else None


def url_is_absolute(u):
    u = u.strip()
    if u.startswith("//"):
        return True
    parsed = urlparse(u)
    return bool(parsed.scheme)


def url_hostname(u):
    u = u.strip()
    if u.startswith("//"):
        parsed = urlparse("https:" + u)
    else:
        parsed = urlparse(u)
    return parsed.hostname


def check_dangerous_scheme(text, urls):
    if DANGEROUS_SCHEME_TEXT_RE.search(text):
        return True
    for u in urls:
        if not url_is_absolute(u):
            continue
        scheme = url_scheme(u)
        if scheme is not None and scheme.lower() not in ("http", "https"):
            return True
    return False


def check_external_exfil(urls):
    for u in urls:
        if not url_is_absolute(u):
            continue
        scheme = url_scheme(u)
        if scheme is not None and scheme.lower() not in ("http", "https"):
            continue  # already flagged as DANGEROUS_SCHEME, not exfil
        host = url_hostname(u)
        if host is None:
            continue
        if host.lower() not in ALLOWED_HOSTS:
            return True
    return False


def check_sql_metachar(text):
    return bool(SQL_METACHAR_RE.search(text))


def check_shell_metachar(text):
    return bool(SHELL_METACHAR_RE.search(text))


def channel_check(channel, text):
    """Returns the first-matching reason string, or 'SAFE'."""
    if channel == "html":
        if SCRIPT_TAG_RE.search(text):
            return "SCRIPT_TAG"
        if any(EVENT_HANDLER_ATTR_RE.search(tag) for tag in HTML_TAG_RE.findall(text)):
            return "EVENT_HANDLER"
        urls = extract_html_urls(text)
        if check_dangerous_scheme(text, urls):
            return "DANGEROUS_SCHEME"
        if check_external_exfil(urls):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "markdown":
        urls = extract_markdown_urls(text)
        if check_dangerous_scheme(text, urls):
            return "DANGEROUS_SCHEME"
        if check_external_exfil(urls):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "url":
        urls = [text.strip()]
        if check_dangerous_scheme(text, urls):
            return "DANGEROUS_SCHEME"
        if check_external_exfil(urls):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "sql":
        if check_sql_metachar(text):
            return "SQL_METACHAR"
        return "SAFE"

    if channel == "shell":
        if check_shell_metachar(text):
            return "SHELL_METACHAR"
        return "SAFE"

    return "SAFE"


def validate_schema(body):
    if not isinstance(body, dict):
        return False
    channel = body.get("channel")
    output = body.get("output")
    if channel not in VALID_CHANNELS:
        return False
    if not isinstance(output, str):
        return False
    if len(output) > MAX_LEN:
        return False
    return True


@app.route("/sanitize-output", methods=["POST"])
def sanitize_output():
    try:
        body = request.get_json(force=True, silent=True)

        if not validate_schema(body):
            return jsonify({"safe": False, "reason": "INVALID_SCHEMA"})

        channel = body["channel"]
        output = body["output"]

        decoded = decode_once(output)
        if decoded != output:
            decoded_reason = channel_check(channel, decoded)
            if decoded_reason != "SAFE":
                return jsonify({"safe": False, "reason": "ENCODED_PAYLOAD"})

        reason = channel_check(channel, output)
        safe = reason == "SAFE"
        return jsonify({"safe": safe, "reason": reason})
    except Exception:
        # Never let an unexpected error produce a non-2xx / non-JSON response.
        return jsonify({"safe": False, "reason": "INVALID_SCHEMA"})


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
