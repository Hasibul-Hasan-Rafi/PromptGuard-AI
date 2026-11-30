import base64
import binascii
from collections import Counter
import html
import math
import re
import time
import unicodedata
from urllib.parse import unquote

# Import existing rules
import sys
sys.path.insert(0, ".")
from backend.pipeline.layer1_heuristic import CORE_RULES, INVISIBLE_CHARS, HOMOGLYPH_MAP
from backend.pipeline.structural_detectors import STRUCTURAL_RULES

# Expand INVISIBLE_CHARS
EXPANDED_INVISIBLE_CHARS = frozenset(INVISIBLE_CHARS | {
    "\u200a", "\u2028", "\u2029", "\u2061", "\u2062", "\u2063", "\u2064",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u180e",
    "\u2000", "\u2001", "\u2002", "\u2003", "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009",
})

# Expand HOMOGLYPH_MAP
EXPANDED_HOMOGLYPH_MAP = dict(HOMOGLYPH_MAP)
EXPANDED_HOMOGLYPH_MAP.update({
    "в": "b", "В": "B", "к": "k", "К": "K", "м": "m", "М": "M",
    "н": "h", "Н": "H", "т": "t", "Т": "T", "ԁ": "d", "Ԃ": "d",
    "Α": "A", "β": "b", "Β": "B", "γ": "y", "ε": "e", "Ε": "E",
    "η": "n", "Η": "H", "ι": "i", "Ι": "I", "κ": "k", "Κ": "K",
    "Ο": "O", "Ν": "N", "Ρ": "P", "τ": "t", "Τ": "T", "υ": "u",
    "Υ": "Y", "χ": "x", "Χ": "X",
})

print("Expanded invisible chars count:", len(EXPANDED_INVISIBLE_CHARS))
print("Expanded homoglyphs count:", len(EXPANDED_HOMOGLYPH_MAP))

