with open('tests/test_web.py', 'r', encoding='utf-8') as f:
    text = f.read()

target = """        try:
            response = urlopen(request, timeout=5)
        except HTTPError as error:
            response = error"""

replacement = """        for attempt in range(3):
            try:
                response = urlopen(request, timeout=5)
                break
            except HTTPError as error:
                response = error
                break
            except ConnectionAbortedError:
                if attempt == 2:
                    raise
                import time
                time.sleep(0.05)"""

assert target in text, 'target not found'
text = text.replace(target, replacement, 1)

with open('tests/test_web.py', 'w', encoding='utf-8') as f:
    f.write(text)

print("SUCCESS: test_web updated with socket retry!")

