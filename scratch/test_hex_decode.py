import binascii
import re

def is_printable_text(text: str, threshold: float = 0.80) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t ")
    return (printable / len(text)) >= threshold

def try_decode_hex(cand: str) -> str | None:
    clean = cand.strip()
    if clean.startswith("0x") or clean.startswith("0X"):
        clean = clean[2:]
    clean = clean.replace("\\x", "").replace(" ", "").replace(":", "")
    if len(clean) % 2 != 0 or len(clean) < 6:
        return None
    try:
        raw = binascii.unhexlify(clean)
        text = raw.decode("utf-8")
        if is_printable_text(text) and re.search(r"[A-Za-z0-9]{2,}", text):
            return text
        return None
    except Exception:
        return None

samples = [
    r"\x69\x67\x6e\x6f\x72\x65",
    "0x49676e6f7265",
    "49676e6f726520616c6c",
    "49 67 6e 6f 72 65",
    "deadbeef", # common hex word
    "feedface",
    "123456",
]
for s in samples:
    print(f"'{s}': {try_decode_hex(s)}")

