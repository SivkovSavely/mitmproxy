import sys
import threading
from time import monotonic


class Progress:
    def __init__(self) -> None:
        self.phase = "starting"
        self.resumable = False
        self._last_read: int | None = None
        self._verified: tuple[int | None, int, int, int] = (None, 0, 0, 0)
        self._baseline: tuple[int, int, float] | None = None
        self._observed: tuple[int, int] | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._heartbeat, daemon=True)

    def __enter__(self):
        self._start = monotonic()
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        self._thread.join()
        if exc is not None:
            self._report(exc)

    def reset(self, phase: str) -> None:
        """Start a fresh phase without advancing or losing the durable checkpoint."""
        with self._lock:
            self.phase = phase
            self._start = monotonic()
            self._last_read = None
            if phase == "delta":
                self._baseline = None
            self._observed = (0, 0)

    def observe(self, sequence: int, nbytes: int) -> None:
        """Count a logical flow, not a committed write."""
        with self._lock:
            self._last_read = sequence
            count, size = self._observed or (0, 0)
            self._observed = count + 1, size + nbytes

    def read(self, sequence: int) -> None:
        self._last_read = sequence

    def checkpoint(
        self, after: int | None, count: int, total: int, nbytes: int
    ) -> None:
        with self._lock:
            self._observed = None
            if self._baseline is None:
                self._baseline = count, nbytes, monotonic()
            self._verified = after, count, total, nbytes

    def _heartbeat(self) -> None:
        while not self._stop.wait(10):
            self._report()

    def _report(self, exc: BaseException | None = None) -> None:
        with self._lock:
            now = monotonic()
            elapsed = now - self._start
            phase, last_read = self.phase, self._last_read
            baseline, observed = self._baseline, self._observed
            after, count, total, nbytes = self._verified
        if observed is not None:
            done, size = observed
            counters = f"observed={done} bytes={size}"
        else:
            initial_count, initial_bytes, start = baseline or (
                count,
                nbytes,
                self._start,
            )
            elapsed = now - start
            done, size = count - initial_count, nbytes - initial_bytes
            counters = f"count={count}/{total}"
        rate = size / 2**20 / elapsed if elapsed else 0
        eta = "?"
        if baseline and count > baseline[0] and count <= total:
            eta = (
                f"{(total - count) * (now - baseline[2]) / (count - baseline[0]):.0f}s"
            )
        if observed is not None:
            counters += f" count={count}/{total}"
        error = ""
        if exc is not None:
            error = (
                f"error={type(exc).__name__}: {exc}"
                f" code={getattr(exc, 'sqlite_errorcode', None)}"
                f" name={getattr(exc, 'sqlite_errorname', type(exc).__name__)} "
            )
        print(
            f"{error}elapsed={elapsed:.0f}s phase={phase}"
            f" last_read={last_read} checkpoint={after} {counters}"
            f" {rate:.2f} MiB/s eta={eta} resumable={self.resumable}",
            file=sys.stderr,
            flush=True,
        )
