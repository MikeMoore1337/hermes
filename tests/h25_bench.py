"""Linux lab only. Invoke measure explicitly inside the isolated network namespace."""
import os
import time

from tests.h25_lab import Lab, CAPACITY


def measure(mode):
    import resource

    if mode not in ("disabled", "available", "unavailable", "overflow"):
        raise ValueError("mode")
    clock = time.perf_counter_ns
    lab = Lab(enabled=mode != "disabled")
    samples, tools = [], []

    def batch():
        for _ in range(2 * CAPACITY):
            start = clock()
            # Same tiny synthetic tool in every mode. Fixture spans have modelled times.
            value = sum(range(100))
            done = clock()
            lab.offer("success", "success", "within_limit")
            end = clock()
            if value != 4950:
                raise RuntimeError("tool")
            tools.append(done - start)
            samples.append(end - start)
            if mode != "overflow" or len(samples) % (2 * CAPACITY) == 0:
                while lab.queue:
                    lab.drain_one()

    for _ in range(4):
        batch()
    samples.clear()
    tools.clear()
    lab.stats.clear()
    cpu = time.process_time_ns()
    wall = clock()
    for _ in range(64):
        batch()
    elapsed = clock() - wall
    cost = time.process_time_ns() - cpu
    start = clock()
    lab.close()
    close = clock() - start
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    expected = {"disabled": (0, 0, 0, 0), "available": (1024, 0, 0, 0),
                "unavailable": (0, 1024, 1024, 0), "overflow": (512, 512, 0, 512)}
    if tuple(lab.stats[k] for k in ("sent", "dropped", "unavailable", "overflow")) != expected[mode]:
        raise RuntimeError("unexpected delivery counts")

    def quantiles(values):
        values.sort()
        return [values[(len(values) * p - 1) // 100] for p in (50, 95, 99)]

    print(mode, "wall/cpu ms", round(elapsed / 1e6, 2), round(cost / 1e6, 2),
          "RSS KiB", rss, "tool ns", quantiles(tools), "with offer ns", quantiles(samples),
          "close ns", close, dict(lab.stats), flush=True)


def repeat(mode):
    # Fresh child per repetition. Include interpreter shutdown in the exit interval.
    import sys
    for _ in range(3):
        reader, writer = os.pipe()
        pid = os.fork()
        if not pid:
            os.close(reader)
            measure(mode)
            os.write(writer, str(time.monotonic_ns()).encode())
            sys.exit(0)
        os.close(writer)
        stamp = os.read(reader, 64)
        os.close(reader)
        _, status = os.waitpid(pid, 0)
        if status or not stamp:
            raise RuntimeError("child")
        print("exit us", (time.monotonic_ns() - int(stamp)) // 1000, flush=True)
