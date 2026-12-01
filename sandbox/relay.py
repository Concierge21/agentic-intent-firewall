"""Session 3 sandbox: stdio <-> UNIX-socket relay. The MCP host (agent framework) spawns this as its 'MCP server' command;
it connects to the AIF gateway's socket. It is a byte pipe: it never parses, rewrites or originates MCP messages."""
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
def up():
    while (b := os.read(0, 65536)): s.sendall(b)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
while (b := s.recv(65536)): os.write(1, b)
