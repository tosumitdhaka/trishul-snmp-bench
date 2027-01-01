"""Bounded inter-phase/final UDP queue audit. Always outside measurements."""

import select
import time

MS = 25
LIMIT = 16


def observe(receive, clock=time.monotonic):
    until = clock() + MS / 1000
    n = 0
    while n < LIMIT:
        remain = until - clock()
        if remain <= 0 or not receive(remain):
            break
        n += 1
    return {"window_ms": MS, "extra": n, "limited": n == LIMIT}


def check(r):
    if r != {"window_ms": MS, "extra": 0, "limited": False} or type(r["extra"]) is not int:
        raise ValueError("late/extra fixture datagrams")
    return r


def socket_quiet(sock):
    def receive(remain):
        if not select.select([sock], [], [], remain)[0]:
            return False
        sock.recvfrom(65535)
        return True

    return observe(receive)
