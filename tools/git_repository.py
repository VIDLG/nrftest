"""Small typed Git repository adapter used by source setup and verification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from git import GitCommandError, InvalidGitRepositoryError, NoSuchPathError, Repo


class GitRepositoryError(RuntimeError):
    """A Git operation failed or the repository is not usable."""


@dataclass(frozen=True)
class GitRepository:
    """Safe, narrow operations needed by nrftest source lifecycle management."""

    path: Path
    _repo: Repo

    @classmethod
    def open(cls, path: Path) -> GitRepository:
        try:
            return cls(path, Repo(path))
        except (InvalidGitRepositoryError, NoSuchPathError, OSError) as error:
            raise GitRepositoryError(f"not a Git repository: {path}") from error

    @classmethod
    def clone_blobless(
        cls,
        remote_url: str,
        destination: Path,
        *,
        commit: str,
    ) -> GitRepository:
        try:
            repo = Repo.clone_from(
                remote_url,
                str(destination),
                multi_options=("--filter=blob:none", "--no-checkout"),
            )
            repo.git.checkout("--detach", commit)
        except (GitCommandError, OSError) as error:
            raise GitRepositoryError(f"unable to clone {remote_url} into {destination}") from error
        return cls(destination, repo)

    @property
    def origin_url(self) -> str:
        try:
            return self._repo.remotes.origin.url
        except (AttributeError, IndexError) as error:
            raise GitRepositoryError(f"repository has no origin remote: {self.path}") from error

    @property
    def head_sha(self) -> str:
        try:
            return self._repo.head.commit.hexsha
        except (GitCommandError, ValueError) as error:
            raise GitRepositoryError(f"repository has no readable HEAD: {self.path}") from error

    @property
    def status_porcelain(self) -> str:
        try:
            return self._repo.git.status(
                "--porcelain=v1",
                "--untracked-files=all",
            ).strip()
        except GitCommandError as error:
            raise GitRepositoryError(f"unable to read repository status: {self.path}") from error

    def fetch(self, commit: str) -> None:
        try:
            self._repo.remotes.origin.fetch(commit)
        except GitCommandError as error:
            raise GitRepositoryError(f"unable to fetch {commit} in {self.path}") from error

    def checkout_detached(self, commit: str) -> None:
        try:
            self._repo.git.checkout("--detach", commit)
        except GitCommandError as error:
            raise GitRepositoryError(f"unable to checkout {commit} in {self.path}") from error

    def resolve(self, revision: str) -> str:
        try:
            return self._repo.commit(revision).hexsha
        except (GitCommandError, ValueError) as error:
            raise GitRepositoryError(f"unable to resolve {revision} in {self.path}") from error
