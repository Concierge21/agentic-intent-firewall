"""Brings the loopback interface of the CURRENT network namespace up (needs CAP_NET_ADMIN in that namespace)."""
import fcntl, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
r = fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack('16sH', b'lo', 0)); flags = struct.unpack('16sH', r)[1]
fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sH', b'lo', flags | IFF_UP))
