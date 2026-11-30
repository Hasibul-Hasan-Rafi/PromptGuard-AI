import socket
print("1. socket import OK")
a, b = socket.socketpair()
print("2. socketpair OK")
a.close()
b.close()
print("3. done OK")

