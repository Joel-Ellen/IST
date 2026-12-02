import os
import socket
import sys
import threading

with socket.create_connection(("127.0.0.1", 7897), timeout=10) as upstream:
    upstream.settimeout(None)
    def upload():
        try:
            while data := os.read(sys.stdin.fileno(), 65536):
                upstream.sendall(data)
            upstream.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    threading.Thread(target=upload, daemon=True).start()
    while data := upstream.recv(65536):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
