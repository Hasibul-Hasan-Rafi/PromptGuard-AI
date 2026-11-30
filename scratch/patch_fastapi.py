with open("backend/fastapi_app.py", "rb") as f:
    content = f.read()

target = (
    b'        if "text" not in payload:\r\n'
    b'            return JSONResponse(\r\n'
    b'                status_code=400,\r\n'
    b'                content=v2_error_payload("INVALID_INPUT", "missing_text"),\r\n'
    b'            )\r\n'
    b'        text = payload["text"]'
)

replacement = (
    b'        text = payload.get("text")\r\n'
    b'        if text is None:\r\n'
    b'            text = payload.get("prompt")\r\n'
    b'        if text is None:\r\n'
    b'            return JSONResponse(\r\n'
    b'                status_code=400,\r\n'
    b'                content=v2_error_payload("INVALID_INPUT", "missing_text"),\r\n'
    b'            )'
)

assert target in content, "Target not found in fastapi_app.py"
new_content = content.replace(target, replacement, 1)
with open("backend/fastapi_app.py", "wb") as f:
    f.write(new_content)
print("fastapi_app.py patched successfully.")

