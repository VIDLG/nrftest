from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import BinaryIO, final

DEFAULT_SESSION_LOCK_PATH = Path(tempfile.gettempdir()) / "nrftest" / "session.lock"


class InterprocessLockError(RuntimeError):
    """Raised when another process owns an nrftest host resource."""


@final
class InterprocessFileLock:
    """Non-blocking, crash-released file lock shared by all Host processes."""

    def __init__(self, path: Path = DEFAULT_SESSION_LOCK_PATH) -> None:
        self._path = path
        self._stream: BinaryIO | None = None

    @property
    def path(self) -> Path:
        return self._path

    @property
    def active(self) -> bool:
        """A removed or replaced filename would allow a second owner on a different inode."""
        stream = self._stream
        if stream is None or stream.closed:
            return False
        try:
            return os.path.samestat(os.fstat(stream.fileno()), self.path.lstat())
        except (OSError, ValueError):
            return False

    def acquire(self) -> None:
        if self._stream is not None:
            raise InterprocessLockError(f"interprocess lock is already held: {self._path}")
        stream: BinaryIO | None = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            stream = self._path.open("a+b", buffering=0)
            if stream.seek(0, os.SEEK_END) == 0:
                _ = stream.write(b"\0")
            stream.seek(0)
            self._lock(stream)
            self._stream = stream
        except BaseException as error:
            if stream is not None:
                self._rollback(stream, error)
            if isinstance(error, OSError):
                raise InterprocessLockError(
                    f"another nrftest session may own {self._path}: {error}"
                ) from error
            raise

    def release(self) -> None:
        stream = self._stream
        if stream is None:
            return
        try:
            stream.seek(0)
            self._unlock(stream)
            stream.close()
            self._stream = None
        except BaseException as error:
            self._rollback(stream, error)
            raise

    def _rollback(self, stream: BinaryIO, primary: BaseException) -> None:
        # An interrupted _lock may already own the lock. Closing releases it on
        # both platforms without trying to unlock an unowned range on Windows.
        try:
            if not stream.closed:
                stream.close()
        except BaseException as cleanup:
            raise BaseExceptionGroup(
                f"interprocess lock cleanup failed: {self._path}", [primary, cleanup]
            ) from None
        finally:
            if self._stream is stream and stream.closed:
                self._stream = None

    @staticmethod
    def _lock(stream: BinaryIO) -> None:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _unlock(stream: BinaryIO) -> None:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
