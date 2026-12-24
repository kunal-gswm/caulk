"""Safe project discovery and file system traversal.

Protects against symlink escapes, directory loops, path traversal, oversized files,
and binary files while identifying project ecosystems.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from caulk.config import CaulkConfig
from caulk.git_exec import run_git, run_git_bytes
from caulk.models import normalize_repo_path


class ScopePathError(ValueError):
    """Raised when a scoped scan path or Git ref is invalid or escapes repo root."""


class ShallowRepoError(RuntimeError):
    """Raised when --since cannot compute a merge-base in a shallow repository."""


@dataclass(frozen=True)
class DiscoveredFile:
    """A project file accepted for inspection."""

    path: Path
    rel_path: str
    size_bytes: int


@dataclass(frozen=True)
class SkippedFile:
    """A file or directory skipped during discovery."""

    rel_path: str
    reason: str


@dataclass
class ProjectInventory:
    """Complete inventory of discovered repository resources."""

    root_path: Path
    files: list[DiscoveredFile] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    ecosystems: set[str] = field(default_factory=set)

    def files_by_name(self, filename: str) -> list[DiscoveredFile]:
        """Find discovered files matching exact filename."""
        return [f for f in self.files if Path(f.rel_path).name.lower() == filename.lower()]

    def files_by_extension(self, *extensions: str) -> list[DiscoveredFile]:
        """Find discovered files matching any of the given extensions."""
        ext_set = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions}
        return [f for f in self.files if Path(f.rel_path).suffix.lower() in ext_set]


def is_binary_content(sample: bytes) -> bool:
    """Heuristic check for binary content using null byte detection."""
    return b"\x00" in sample


def matches_any_pattern(rel_path: str, name: str, patterns: list[str]) -> bool:
    """Check if a path or filename matches any exclusion pattern."""
    normalized_rel = normalize_repo_path(rel_path)
    parts = normalized_rel.split("/")

    for pattern in patterns:
        p_clean = pattern.strip().replace("\\", "/")
        if not p_clean:
            continue

        # Exact match on directory/file name
        if name == p_clean or name.lower() == p_clean.lower():
            return True

        # Match path component (e.g. "node_modules" in "src/node_modules/foo.js")
        if p_clean in parts:
            return True

        # Glob matching against relative path
        if fnmatch.fnmatch(normalized_rel, p_clean) or fnmatch.fnmatch(
            normalized_rel, f"*/{p_clean}"
        ):
            return True
        if fnmatch.fnmatch(name, p_clean):
            return True

    return False


def discover_project(
    target_dir: Path | str,
    config: CaulkConfig | None = None,
) -> ProjectInventory:
    """Safely traverse and inventory a target directory."""
    cfg = config or CaulkConfig()

    resolved_root = Path(target_dir).resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(f"Target directory does not exist: {target_dir}")
    if not resolved_root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {target_dir}")

    inventory = ProjectInventory(root_path=resolved_root)

    # Walk directory tree safely
    for root, dirnames, filenames in os.walk(str(resolved_root), followlinks=False):
        current_dir = Path(root)

        # Depth check
        try:
            rel_dir = current_dir.relative_to(resolved_root)
        except ValueError:
            # Traversal escape
            inventory.skipped.append(
                SkippedFile(rel_path=str(current_dir), reason="symlink_escape")
            )
            dirnames.clear()
            continue

        depth = len(rel_dir.parts)
        if depth > cfg.max_directory_depth:
            inventory.skipped.append(
                SkippedFile(
                    rel_path=normalize_repo_path(rel_dir),
                    reason=f"exceeded_max_depth_{cfg.max_directory_depth}",
                )
            )
            dirnames.clear()
            continue

        # Prune excluded directories in-place to prevent traversing them
        kept_dirs: list[str] = []
        for d in dirnames:
            dir_path = current_dir / d
            rel_d = normalize_repo_path(dir_path.relative_to(resolved_root))

            # Symlink escape check for directory symlinks
            if dir_path.is_symlink():
                try:
                    resolved_d = dir_path.resolve()
                    if not resolved_d.is_relative_to(resolved_root):
                        inventory.skipped.append(
                            SkippedFile(rel_path=rel_d, reason="symlink_outside_root")
                        )
                        continue
                    if not dir_path.exists():
                        inventory.skipped.append(
                            SkippedFile(rel_path=rel_d, reason="dangling_symlink")
                        )
                        continue
                except (OSError, RuntimeError):
                    inventory.skipped.append(
                        SkippedFile(rel_path=rel_d, reason="unresolvable_symlink")
                    )
                    continue

                if matches_any_pattern(rel_d, d, cfg.exclude_patterns):
                    inventory.skipped.append(
                        SkippedFile(rel_path=rel_d, reason="excluded_directory")
                    )
                    continue

                target_rel = resolved_d.relative_to(resolved_root)
                target_rel_str = normalize_repo_path(target_rel)
                if resolved_d != resolved_root and (
                    matches_any_pattern(target_rel_str, resolved_d.name, cfg.exclude_patterns)
                    or len(target_rel.parts) > cfg.max_directory_depth
                    or len(Path(rel_d).parts) > cfg.max_directory_depth
                ):
                    kept_dirs.append(d)
                    continue

                inventory.skipped.append(SkippedFile(rel_path=rel_d, reason="internal_dir_symlink"))
                continue

            # Exclusion check
            if matches_any_pattern(rel_d, d, cfg.exclude_patterns):
                inventory.skipped.append(SkippedFile(rel_path=rel_d, reason="excluded_directory"))
                continue

            kept_dirs.append(d)

        dirnames[:] = kept_dirs

        # Process files in current directory
        for fname in filenames:
            file_path = current_dir / fname
            try:
                rel_f = normalize_repo_path(file_path.relative_to(resolved_root))
            except ValueError:
                inventory.skipped.append(
                    SkippedFile(rel_path=fname, reason="path_resolution_error")
                )
                continue

            # Symlink escape check
            if file_path.is_symlink():
                try:
                    resolved_f = file_path.resolve()
                    if not resolved_f.is_relative_to(resolved_root):
                        inventory.skipped.append(
                            SkippedFile(rel_path=rel_f, reason="symlink_outside_root")
                        )
                        continue
                    if not file_path.exists():
                        inventory.skipped.append(
                            SkippedFile(rel_path=rel_f, reason="dangling_symlink")
                        )
                        continue
                except (OSError, RuntimeError):
                    inventory.skipped.append(
                        SkippedFile(rel_path=rel_f, reason="unresolvable_symlink")
                    )
                    continue

            # Exclusion check
            if matches_any_pattern(rel_f, fname, cfg.exclude_patterns):
                inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="excluded_file"))
                continue

            # Stat file safely
            try:
                stat_result = file_path.stat()
            except (OSError, PermissionError) as err:
                inventory.skipped.append(
                    SkippedFile(rel_path=rel_f, reason=f"unreadable_file_{type(err).__name__}")
                )
                continue

            # Empty files can be recorded without binary check
            if stat_result.st_size == 0:
                inventory.files.append(
                    DiscoveredFile(
                        path=file_path,
                        rel_path=rel_f,
                        size_bytes=0,
                    )
                )
                continue

            # Read sample for NUL-byte binary check (and PostScript/PDF header check if oversized)
            try:
                with open(file_path, "rb") as bf:
                    sample = bf.read(min(8192, stat_result.st_size))
                    is_oversized = stat_result.st_size > cfg.max_file_size_bytes
                    if is_binary_content(sample) or (
                        is_oversized and sample.startswith((b"%!PS-Adobe-", b"%PDF-"))
                    ):
                        inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="binary_file"))
                        continue
            except (OSError, PermissionError) as err:
                inventory.skipped.append(
                    SkippedFile(rel_path=rel_f, reason=f"read_error_{type(err).__name__}")
                )
                continue

            # Size limit check for non-binary files
            if stat_result.st_size > cfg.max_file_size_bytes:
                inventory.skipped.append(
                    SkippedFile(
                        rel_path=rel_f,
                        reason=f"file_too_large_{stat_result.st_size}_bytes",
                    )
                )
                continue

            inventory.files.append(
                DiscoveredFile(
                    path=file_path,
                    rel_path=rel_f,
                    size_bytes=stat_result.st_size,
                )
            )

    # Detect ecosystems from discovered manifests
    _detect_ecosystems(inventory)

    return inventory


def _detect_ecosystems(inventory: ProjectInventory) -> None:
    """Identify project ecosystems based on manifests present in inventory."""
    filenames_lower = {Path(f.rel_path).name.lower() for f in inventory.files}

    # Python ecosystem
    python_manifests = {
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
    }
    if python_manifests & filenames_lower:
        inventory.ecosystems.add("python")

    # JavaScript / Node.js ecosystem
    js_manifests = {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
    }
    if js_manifests & filenames_lower:
        inventory.ecosystems.add("javascript")

    # Docker ecosystem
    docker_manifests = {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
    }
    if (docker_manifests & filenames_lower) or any(
        f.startswith("dockerfile.") for f in filenames_lower
    ):
        inventory.ecosystems.add("docker")


def _inspect_working_tree_file(
    *,
    resolved_root: Path,
    candidate: Path,
    rel_f: str,
    cfg: CaulkConfig,
    inventory: ProjectInventory,
) -> None:
    """Validate and add a single working-tree file or record its skip reason."""
    if candidate.is_symlink():
        try:
            target = candidate.resolve()
            target.relative_to(resolved_root)
        except ValueError:
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="symlink_outside_root"))
            return
        except OSError:
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="unresolvable_symlink"))
            return
        if not candidate.exists():
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="dangling_symlink"))
            return

    if candidate.is_dir():
        inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="submodule_skipped"))
        return

    try:
        stat_result = candidate.stat()
    except (OSError, PermissionError) as err:
        inventory.skipped.append(
            SkippedFile(rel_path=rel_f, reason=f"unreadable_file_{type(err).__name__}")
        )
        return

    try:
        with open(candidate, "rb") as bf:
            sample = bf.read(min(8192, stat_result.st_size))
            is_oversized = stat_result.st_size > cfg.max_file_size_bytes
            if is_binary_content(sample) or (
                is_oversized and sample.startswith((b"%!PS-Adobe-", b"%PDF-"))
            ):
                inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="binary_file"))
                return
    except (OSError, PermissionError) as err:
        inventory.skipped.append(
            SkippedFile(rel_path=rel_f, reason=f"read_error_{type(err).__name__}")
        )
        return

    if stat_result.st_size > cfg.max_file_size_bytes:
        inventory.skipped.append(
            SkippedFile(
                rel_path=rel_f,
                reason=f"file_too_large_{stat_result.st_size}_bytes",
            )
        )
        return

    inventory.files.append(
        DiscoveredFile(
            path=candidate,
            rel_path=rel_f,
            size_bytes=stat_result.st_size,
        )
    )


def discover_scoped_files(
    target_dir: Path | str,
    paths: Sequence[str],
    config: CaulkConfig | None = None,
) -> ProjectInventory:
    """Resolve and inspect an explicit list of scoped file paths inside target_dir."""
    cfg = config or CaulkConfig()
    resolved_root = Path(target_dir).resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {target_dir}")

    inventory = ProjectInventory(root_path=resolved_root)
    seen: set[str] = set()

    for raw_p in paths:
        p = Path(raw_p)
        if p.is_absolute():
            try:
                rel_obj = p.resolve().relative_to(resolved_root)
            except ValueError as err:
                raise ScopePathError(
                    f"Scoped path '{raw_p}' is outside repository root '{resolved_root}'."
                ) from err
            candidate = resolved_root / rel_obj
            rel_f = normalize_repo_path(str(rel_obj))
        else:
            candidate = resolved_root / p
            if candidate.is_symlink():
                # Check lexical parent traversal before symlink resolution
                lexical = os.path.normpath(raw_p)
                if lexical.startswith("..") or os.path.isabs(lexical):
                    raise ScopePathError(
                        f"Scoped path '{raw_p}' traverses outside repository root."
                    )
                rel_f = normalize_repo_path(lexical)
            else:
                try:
                    resolved_cand = candidate.resolve()
                    rel_obj = resolved_cand.relative_to(resolved_root)
                except ValueError as err:
                    raise ScopePathError(
                        f"Scoped path '{raw_p}' traverses outside repository root."
                    ) from err
                candidate = resolved_cand
                rel_f = normalize_repo_path(str(rel_obj))

        if rel_f in seen:
            continue
        seen.add(rel_f)

        if not candidate.is_symlink() and not candidate.exists():
            raise ScopePathError(f"Scoped file not found: {raw_p}")
        if candidate.is_dir() and not candidate.is_symlink():
            raise ScopePathError(f"Scoped path is a directory, expected a file: {raw_p}")

        if matches_any_pattern(rel_f, Path(rel_f).name, cfg.exclude_patterns):
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="excluded_by_config"))
            continue

        _inspect_working_tree_file(
            resolved_root=resolved_root,
            candidate=candidate,
            rel_f=rel_f,
            cfg=cfg,
            inventory=inventory,
        )

    _detect_ecosystems(inventory)
    return inventory


def _parse_git_name_status_z(raw: str) -> list[tuple[str, str]]:
    """Parse `git diff --name-status -z` output into (status, path) pairs."""
    tokens = [t for t in raw.split("\x00") if t != ""]
    entries: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        i += 1
        if status.startswith(("R", "C")):
            if i + 1 < len(tokens):
                _old_path = tokens[i]
                new_path = tokens[i + 1]
                entries.append((status, normalize_repo_path(new_path)))
                i += 2
            else:
                break
        else:
            if i < len(tokens):
                entries.append((status, normalize_repo_path(tokens[i])))
                i += 1
            else:
                break
    return entries


def discover_git_scoped(
    target_dir: Path | str,
    *,
    mode: str,
    base_ref: str | None = None,
    config: CaulkConfig | None = None,
) -> tuple[ProjectInventory, dict[Path, bytes], list[str]]:
    """Discover files for --staged (index blobs) or --since <ref> (working tree)."""
    cfg = config or CaulkConfig()
    resolved_root = Path(target_dir).resolve()
    inventory = ProjectInventory(root_path=resolved_root)
    in_memory_bytes: dict[Path, bytes] = {}
    scoped_paths: list[str] = []

    if mode == "staged":
        diff_args = ["diff", "--cached", "--name-status", "-z", "--no-ext-diff", "--no-textconv"]
    elif mode == "since":
        if (
            not base_ref
            or not base_ref.strip()
            or base_ref.startswith("-")
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in base_ref)
        ):
            raise ScopePathError(f"Invalid --since ref: {base_ref!r}")
        verify = run_git(
            resolved_root,
            ["rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}"],
        )
        if verify.returncode != 0:
            raise ScopePathError(
                f"Cannot resolve --since ref '{base_ref}': {verify.stderr.strip()}"
            )
        resolved_sha = verify.stdout.strip()
        shallow_res = run_git(resolved_root, ["rev-parse", "--is-shallow-repository"])
        if shallow_res.returncode == 0 and shallow_res.stdout.strip() == "true":
            mb_res = run_git(
                resolved_root, ["merge-base", "--end-of-options", resolved_sha, "HEAD"]
            )
            if mb_res.returncode != 0:
                raise ShallowRepoError(
                    f"Cannot compute merge-base for --since '{base_ref}' in shallow clone."
                )
        diff_args = [
            "diff",
            "--name-status",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--end-of-options",
            resolved_sha,
            "--",
        ]
    else:
        raise ValueError(f"Unsupported git scope mode: {mode}")

    res = run_git(resolved_root, diff_args)
    if res.returncode != 0:
        raise ScopePathError(
            f"Git diff failed for --{mode}: {res.stderr.strip() or f'exit {res.returncode}'}"
        )

    # Check submodule (160000) paths in index
    ls_res = run_git(resolved_root, ["ls-files", "-s", "-z"])
    submodule_paths: set[str] = set()
    if ls_res.returncode == 0 and ls_res.stdout:
        for rec in ls_res.stdout.split("\x00"):
            if rec.startswith("160000 "):
                tab_parts = rec.split("\t", 1)
                if len(tab_parts) == 2:
                    submodule_paths.add(normalize_repo_path(tab_parts[1]))

    entries = _parse_git_name_status_z(res.stdout)
    seen: set[str] = set()

    for status, rel_f in entries:
        if status.startswith("D"):
            # Deleted file: nothing to scan
            continue
        if rel_f in seen:
            continue
        seen.add(rel_f)
        scoped_paths.append(rel_f)

        if rel_f in submodule_paths:
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="submodule_skipped"))
            continue

        if matches_any_pattern(rel_f, Path(rel_f).name, cfg.exclude_patterns):
            inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="excluded_by_config"))
            continue

        file_path = resolved_root / rel_f
        if mode == "staged":
            blob_res = run_git_bytes(resolved_root, ["show", f":0:{rel_f}"])
            if blob_res.returncode != 0:
                inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="read_error_GitShow"))
                continue
            raw_bytes = blob_res.stdout
            is_oversized = len(raw_bytes) > cfg.max_file_size_bytes
            if is_binary_content(raw_bytes[:8192]) or (
                is_oversized and raw_bytes[:16].startswith((b"%!PS-Adobe-", b"%PDF-"))
            ):
                inventory.skipped.append(SkippedFile(rel_path=rel_f, reason="binary_file"))
                continue
            if is_oversized:
                inventory.skipped.append(
                    SkippedFile(
                        rel_path=rel_f,
                        reason=f"file_too_large_{len(raw_bytes)}_bytes",
                    )
                )
                continue
            in_memory_bytes[file_path] = raw_bytes
            inventory.files.append(
                DiscoveredFile(path=file_path, rel_path=rel_f, size_bytes=len(raw_bytes))
            )
        else:
            _inspect_working_tree_file(
                resolved_root=resolved_root,
                candidate=file_path,
                rel_f=rel_f,
                cfg=cfg,
                inventory=inventory,
            )

    _detect_ecosystems(inventory)
    return inventory, in_memory_bytes, scoped_paths
