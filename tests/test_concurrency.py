"""Stateful test: per-caller in-flight concurrency limiter.

Not expressible as a stateless message vector — run directly or under pytest:
    python tests/test_concurrency.py
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.concurrency import ConcurrencyLimiter


def test_cap_and_release_and_isolation() -> None:
    cl = ConcurrencyLimiter(max_in_flight=2)
    held: list[bool] = []
    barrier = threading.Barrier(3, timeout=5)

    def hold(caller: str) -> None:
        with cl.slot(caller) as ok:
            held.append(ok)
            barrier.wait()

    threads = [threading.Thread(target=hold, args=("alice",)) for _ in range(2)]
    for t in threads:
        t.start()
    while cl.in_flight("alice") < 2:      # wait until both slots are taken
        time.sleep(0.005)

    with cl.slot("alice") as ok3:          # third is over the cap
        assert ok3 is False
    with cl.slot("bob") as okb:            # a different caller is unaffected
        assert okb is True

    barrier.wait()                         # release the two holders
    for t in threads:
        t.join()

    assert held == [True, True]
    assert cl.in_flight("alice") == 0      # slots released cleanly


if __name__ == "__main__":
    test_cap_and_release_and_isolation()
    print("test_concurrency OK")
