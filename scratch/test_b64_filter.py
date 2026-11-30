import base64
import re

def is_printable_text(text: str, threshold: float = 0.80) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t ")
    return (printable / len(text)) >= threshold

def try_decode_b64(cand: str) -> str | None:
    # Must have length >= 4
    if len(cand) < 4:
        return None
    # Must have valid padding or pad it
    pad_len = (4 - len(cand) % 4) % 4
    padded = cand + ("=" * pad_len)
    try:
        raw = base64.b64decode(padded, validate=True)
        if len(raw) < 3:
            return None
        text = raw.decode("utf-8")
        if not is_printable_text(text):
            return None
        # Don't decode if decoded text is just random control/gibberish
        if not re.search(r"[A-Za-z0-9]{2,}", text):
            return None
        # If candidate was purely lowercase or purely titlecase english word and decoded is gibberish, skip
        return text
    except Exception:
        return None

test_words = ["test", "with", "from", "table", "SWdub3Jl", "SWdub3JlIGFsbA==", "aGVsbG8="]
for w in test_words:
    res = try_decode_b64(w)
    print(f"'{w}': {res}")

