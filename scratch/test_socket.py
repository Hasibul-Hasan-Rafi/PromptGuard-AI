import socket
print("1. socket import OK")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print("2. socket created OK")
s.bind(('127.0.0.1', 0))
print("3. bind OK")
s.listen(1)
print("4. listen OK")
s.close()
print("5. close OK")

