import os
import socketserver
import subprocess
import threading
from pathlib import Path

bridge = Path(__file__).with_name("ist-proxy-windows.py").resolve()
windows_bridge = subprocess.check_output(["wslpath", "-w", str(bridge)], text=True).strip()
windows_python = "/mnt/c/Users/17873/AppData/Local/Programs/Python/Python311/python.exe"

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with subprocess.Popen([windows_python, windows_bridge], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            def upload():
                try:
                    while data := self.request.recv(65536):
                        child.stdin.write(data)
                        child.stdin.flush()
                except OSError:
                    pass
                finally:
                    child.stdin.close()
            threading.Thread(target=upload, daemon=True).start()
            try:
                while data := os.read(child.stdout.fileno(), 65536):
                    self.request.sendall(data)
            except OSError:
                pass
            finally:
                if child.poll() is None:
                    child.terminate()

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

with Server((os.environ.get("IST_PROXY_BIND", "127.0.0.1"), int(os.environ.get("IST_PROXY_PORT", "17897"))), Handler) as server:
    server.serve_forever()
