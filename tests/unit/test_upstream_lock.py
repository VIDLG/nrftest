from pathlib import Path

import pytest

from tools import setup_upstream
from tools.config import ResolvedValue
from tools.setup_upstream import LOCK_PATH, ZephyrPin, load_upstream_pins


def test_upstream_lock_uses_repository_and_full_commits() -> None:
    pins = load_upstream_pins(LOCK_PATH)

    assert pins.zephyr.repository.endswith("/zephyr.git")
    assert len(pins.zephyr.commit) == 40
    assert pins.zephyr.commit == pins.zephyr.commit.lower()
    assert pins.zephyr.sdk_version == "1.0.1"
    assert pins.zephyr.sdk_gnu_toolchains == ("arm-zephyr-eabi",)
    assert not hasattr(pins, "autopts")


def test_zephyr_tag_is_not_required(tmp_path: Path) -> None:
    lock = tmp_path / "upstream.lock.toml"
    _ = lock.write_text(
        """
        schema_version = 1
        [zephyr]
        repository = "https://github.com/VIDLG/zephyr.git"
        commit = "0123456789abcdef0123456789abcdef01234567"
        sdk_version = "1.0.1"
        sdk_gnu_toolchains = ["arm-zephyr-eabi"]
        """,
        encoding="utf-8",
    )

    pins = load_upstream_pins(lock)

    assert pins.zephyr.repository == "https://github.com/VIDLG/zephyr.git"
    assert not hasattr(pins.zephyr, "tag")


def _zephyr_pin() -> ZephyrPin:
    return ZephyrPin(
        repository="https://github.com/VIDLG/zephyr.git",
        commit="0123456789abcdef0123456789abcdef01234567",
        sdk_version="1.0.1",
        sdk_gnu_toolchains=("arm-zephyr-eabi",),
    )


class _FakeRepository:
    def __init__(
        self,
        *,
        origin: str = "https://github.com/VIDLG/zephyr.git",
        head: str = "0123456789abcdef0123456789abcdef01234567",
        status: str = "",
        resolved: str = "module-commit",
    ) -> None:
        self.origin_url = origin
        self.head_sha = head
        self.status_porcelain = status
        self.resolved = resolved
        self.operations: list[tuple[str, str]] = []

    def fetch(self, commit: str) -> None:
        self.operations.append(("fetch", commit))

    def checkout_detached(self, commit: str) -> None:
        self.operations.append(("checkout", commit))

    def resolve(self, revision: str) -> str:
        assert revision == "module-pin"
        return self.resolved


def test_zephyr_init_uses_canonical_source_and_workspace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zephyr_root = tmp_path / "zephyr"
    workspace_root = tmp_path / "workspace"
    commands: list[list[str]] = []
    fake = _FakeRepository()
    monkeypatch.setattr(setup_upstream.GitRepository, "open", staticmethod(lambda path: fake))
    monkeypatch.setattr(setup_upstream, "_run", lambda command, **_: commands.append(command))
    monkeypatch.setattr(setup_upstream, "_validate_repository", lambda *args, **kwargs: None)

    setup_upstream._setup_zephyr_sources(_zephyr_pin(), zephyr_root, workspace_root, update=False)

    assert (workspace_root / "zephyr").is_symlink()
    assert (workspace_root / "zephyr").resolve() == zephyr_root.resolve()
    assert fake.operations == []
    assert commands == [
        ["west", "init", "-l", "zephyr"],
        ["west", "update"],
    ]


def test_existing_west_workspace_migrates_missing_manifest_to_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zephyr_root = tmp_path / "zephyr"
    workspace_root = tmp_path / "workspace"
    (workspace_root / ".west").mkdir(parents=True)
    commands: list[list[str]] = []
    monkeypatch.setattr(setup_upstream, "_validate_repository", lambda *args, **kwargs: None)
    monkeypatch.setattr(setup_upstream, "_run", lambda command, **_: commands.append(command))

    setup_upstream._setup_zephyr_sources(_zephyr_pin(), zephyr_root, workspace_root, update=False)

    assert (workspace_root / "zephyr").is_symlink()
    assert (workspace_root / "zephyr").resolve() == zephyr_root.resolve()
    assert commands == [["west", "update"]]


def test_existing_mismatched_source_is_rejected_without_reset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zephyr_root = tmp_path / "zephyr"
    workspace_root = tmp_path / "workspace"
    commands: list[list[str]] = []
    fake = _FakeRepository(origin="https://github.com/zephyrproject-rtos/zephyr.git")
    monkeypatch.setattr(setup_upstream.GitRepository, "open", staticmethod(lambda path: fake))
    monkeypatch.setattr(setup_upstream, "_run", lambda command, **_: commands.append(command))

    with pytest.raises(setup_upstream.SetupError, match="independent workspace"):
        setup_upstream._setup_zephyr_sources(
            _zephyr_pin(), zephyr_root, workspace_root, update=False
        )

    assert commands == []


def test_old_completion_marker_is_not_treated_as_ready(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace_root = tmp_path / "workspace"
    zephyr_root = tmp_path / "zephyr"
    (workspace_root / ".west").mkdir(parents=True)
    (workspace_root / "zephyr").symlink_to(zephyr_root, target_is_directory=True)
    marker = workspace_root / setup_upstream.SOURCES_READY_MARKER
    _ = marker.write_text("zephyr=old\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(setup_upstream, "_validate_repository", lambda *args, **kwargs: None)
    monkeypatch.setattr(setup_upstream, "_run", lambda command, **_: commands.append(command))

    setup_upstream._setup_zephyr_sources(_zephyr_pin(), zephyr_root, workspace_root, update=False)

    assert commands == [["west", "update"]]
    assert marker.read_text(encoding="utf-8") == f"zephyr={_zephyr_pin().commit}\n"


@pytest.mark.parametrize("entry", ["setup", "verify"])
@pytest.mark.parametrize(
    "status",
    [
        " M tests/bluetooth/tester/Kconfig",
        "M  tests/bluetooth/tester/src/btp_gatt.c",
        "MM subsys/bluetooth/host/att.c",
        "?? tests/bluetooth/tester/read_hold/main.c",
        "?? tests/bluetooth/tester/read_hold/host_shim.h",
        "?? tests/bluetooth/tester/read_hold/run.py",
        "R  old.c -> renamed.c",
        "!",
    ],
)
def test_setup_and_verify_have_no_dirty_source_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str, status: str
) -> None:
    root = tmp_path / "zephyr"
    workspace = tmp_path / "workspace"
    (root / ".git").mkdir(parents=True)
    (workspace / ".west").mkdir(parents=True)
    pins = load_upstream_pins()
    marker = workspace / setup_upstream.SOURCES_READY_MARKER
    marker.write_text(f"zephyr={pins.zephyr.commit}\n", encoding="utf-8")
    original_marker = marker.read_bytes()
    writes: list[list[str]] = []
    fake = _FakeRepository(
        origin=pins.zephyr.repository,
        head=pins.zephyr.commit,
        status=status,
    )
    monkeypatch.setattr(setup_upstream.GitRepository, "open", staticmethod(lambda path: fake))
    monkeypatch.setattr(setup_upstream, "_run", lambda command, **kwargs: writes.append(command))
    monkeypatch.setattr(setup_upstream, "_require_commands", lambda: None)
    with pytest.raises(setup_upstream.SetupError, match="clean locked checkout"):
        if entry == "setup":
            setup_upstream._setup_zephyr_sources(pins.zephyr, root, workspace, update=True)
        else:
            setup_upstream.verify_upstream(
                pins,
                {
                    "zephyr_root": ResolvedValue(str(root), "test"),
                    "west_workspace": ResolvedValue(str(workspace), "test"),
                    "zephyr_sdk_root": ResolvedValue(str(tmp_path / "sdk"), "test"),
                },
            )
    assert writes == []
    assert marker.read_bytes() == original_marker


def test_verify_upstream_checks_zephyr_and_sdk_without_autopts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pins = load_upstream_pins()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / setup_upstream.SOURCES_READY_MARKER).write_text(
        f"zephyr={pins.zephyr.commit}\n", encoding="utf-8"
    )
    zephyr = _FakeRepository(origin=pins.zephyr.repository, head=pins.zephyr.commit)
    checkouts = {
        tmp_path / "zephyr": zephyr,
        workspace / "zephyr": zephyr,
    }
    monkeypatch.setattr(setup_upstream.GitRepository, "open", staticmethod(checkouts.__getitem__))
    monkeypatch.setattr(setup_upstream, "_require_commands", lambda: None)
    monkeypatch.setattr(setup_upstream, "_validate_west_modules", lambda root: 3)
    sdk_checks: list[tuple[Path, str]] = []
    monkeypatch.setattr(
        setup_upstream, "_validate_sdk", lambda path, version: sdk_checks.append((path, version))
    )
    firmware = {
        "zephyr_root": ResolvedValue(str(tmp_path / "zephyr"), "test"),
        "west_workspace": ResolvedValue(str(workspace), "test"),
        "zephyr_sdk_root": ResolvedValue(str(tmp_path / "sdk"), "test"),
    }
    assert setup_upstream.verify_firmware_sources(pins, firmware) == 3
    assert sdk_checks == [(tmp_path / "sdk", pins.zephyr.sdk_version)]
    setup_upstream.verify_upstream(pins, firmware)
    zephyr.status_porcelain = " M Kconfig"
    with pytest.raises(setup_upstream.SetupError, match="Zephyr checkout contains local changes"):
        setup_upstream.verify_upstream(pins, firmware)


@pytest.mark.parametrize("name", ["manifest", "zephyr", "hal_nordic"])
@pytest.mark.parametrize("failure", [None, "dirty", "revision"])
def test_west_checks_every_project_even_with_manifest_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, failure: str | None
) -> None:
    module = tmp_path / "modules/hal/nordic"
    calls: list[list[str]] = []

    def capture(command: list[str], *, cwd: Path) -> str:
        calls.append(command)
        assert command[0] == "west"
        assert cwd == tmp_path
        return f"{name}|{module}|module-pin"

    fake = _FakeRepository(
        head="wrong-commit" if failure == "revision" else "module-commit",
        status="?? untracked/input.c" if failure == "dirty" else "",
    )
    monkeypatch.setattr(setup_upstream, "_capture", capture)
    monkeypatch.setattr(setup_upstream.GitRepository, "open", staticmethod(lambda path: fake))
    if failure is None:
        assert setup_upstream._validate_west_modules(tmp_path) == 1
    else:
        with pytest.raises(
            setup_upstream.SetupError,
            match="local changes" if failure == "dirty" else "revision mismatch",
        ):
            setup_upstream._validate_west_modules(tmp_path)
    assert calls == [["west", "list", "-f", "{name}|{abspath}|{revision}"]]
