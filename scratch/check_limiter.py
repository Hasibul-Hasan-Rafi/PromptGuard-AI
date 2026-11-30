import sys, os
sys.path.insert(0, os.path.abspath("."))
from backend.security import get_global_rate_limiter
limiter = get_global_rate_limiter()
print("Rate limiter type:", type(limiter))
print("Is reachable:", limiter.is_reachable())

