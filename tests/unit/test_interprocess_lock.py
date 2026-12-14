import subprocess
import sys
from pathlib import Path
from typing import BinaryIO

import pytest

from host.nrftest_fixture.interprocess_lock import InterprocessFileLock, InterprocessLockError


def test_interprocess_lock_rejects_conflict_and_can_be_reacquired(tmp_path: Path) -> None:
    path = tmp_path / "autopts.lock"
    first = InterprocessFileLock(path)
    second = InterprocessFileLock(path)

    first.acquire()
    try:
        with pytest.raises(InterprocessLockError, match="another nrftest session") as busy:
            second.acquire()
        assert isinstance(busy.value.__cause__, OSError)
        assert first.active and not second.active
    finally:
        first.release()

    second.acquire()
    second.release()
    assert path.is_file()


def _assert_released(lock: InterprocessFileLock) -> None:
    assert not lock.active
    other = InterprocessFileLock(lock.path)
    other.acquire()
    other.release()


@pytest.mark.parametrize("operation", ["acquire", "release"])
@pytest.mark.parametrize("close_fails", [False, True], ids=["close-ok", "close-error"])
def test_interrupted_native_lock_operation_releases_with_live_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, close_fails: bool
) -> None:
    lock = InterprocessFileLock(tmp_path / "session.lock")
    interrupted = KeyboardInterrupt(operation)
    close_error = OSError("close failed")

    def interrupt_while_locked(stream: BinaryIO) -> None:
        if operation == "acquire":
            InterprocessFileLock._lock(stream)
        if close_fails:
            close = stream.close

            def fail_after_close() -> None:
                close()
                raise close_error

            monkeypatch.setattr(stream, "close", fail_after_close)
        raise interrupted

    if operation == "acquire":
        monkeypatch.setattr(lock, "_lock", interrupt_while_locked)
        action = lock.acquire
    else:
        lock.acquire()
        monkeypatch.setattr(lock, "_unlock", interrupt_while_locked)
        action = lock.release

    with pytest.raises((KeyboardInterrupt, BaseExceptionGroup)) as caught:
        action()
    if close_fails:
        assert isinstance(caught.value, BaseExceptionGroup)
        assert caught.value.exceptions == (interrupted, close_error)
    else:
        assert caught.value is interrupted

    assert interrupted.__traceback__ is not None
    _assert_released(lock)


@pytest.mark.parametrize("operation", ["acquire", "release"])
def test_interrupted_stream_handoff_does_not_strand_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    lock = InterprocessFileLock(tmp_path / "session.lock")
    interrupted = KeyboardInterrupt(operation)
    if operation == "release":
        lock.acquire()

    def interrupt_after_store(owner: InterprocessFileLock, name: str, value: object) -> None:
        object.__setattr__(owner, name, value)
        if owner is lock and name == "_stream" and (value is None) == (operation == "release"):
            raise interrupted

    action = lock.acquire if operation == "acquire" else lock.release
    with monkeypatch.context() as patch:
        patch.setattr(InterprocessFileLock, "__setattr__", interrupt_after_store)
        with pytest.raises(KeyboardInterrupt) as caught:
            action()

    assert caught.value is interrupted
    _assert_released(lock)
    lock.acquire()
    lock.release()


def test_interrupted_close_after_unlock_still_closes_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = InterprocessFileLock(tmp_path / "session.lock")
    lock.acquire()
    stream = lock._stream
    assert stream is not None
    close = stream.close
    interrupted = KeyboardInterrupt("before close")

    def interrupt_once() -> None:
        monkeypatch.setattr(stream, "close", close)
        raise interrupted

    monkeypatch.setattr(stream, "close", interrupt_once)
    with pytest.raises(KeyboardInterrupt) as caught:
        lock.release()

    assert caught.value is interrupted
    assert stream.closed
    _assert_released(lock)


def test_interprocess_lock_rejects_another_python_process(tmp_path: Path) -> None:
    path = tmp_path / "autopts.lock"
    first = InterprocessFileLock(path)
    script = (
        "from pathlib import Path; "
        "from host.nrftest_fixture.interprocess_lock import InterprocessFileLock; "
        f"InterprocessFileLock(Path({str(path)!r})).acquire()"
    )

    first.acquire()
    try:
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    finally:
        first.release()

    assert result.returncode != 0
    assert "another nrftest session" in result.stderr
