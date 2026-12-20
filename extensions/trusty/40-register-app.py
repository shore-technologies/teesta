#!/usr/bin/env python3
import os
import pathlib
import subprocess
import sys


APP_PATH = "trusty/user/app/" + os.environ["TRUSTY_APP_NAME"]


def fail(message: str) -> None:
    raise SystemExit(message)


def git_environment(source_root: pathlib.Path, file_path: pathlib.Path) -> dict[str, str]:
    env = os.environ.copy()
    config_index = int(env.get("GIT_CONFIG_COUNT", "0"))
    current = file_path.parent.resolve()
    root = source_root.resolve()
    while True:
        env[f"GIT_CONFIG_KEY_{config_index}"] = "safe.directory"
        env[f"GIT_CONFIG_VALUE_{config_index}"] = str(current)
        config_index += 1
        if current == root:
            break
        if root not in current.parents:
            fail(f"registration file is outside the Trusty source tree: {file_path}")
        current = current.parent
    env["GIT_CONFIG_COUNT"] = str(config_index)
    return env


def restore_tracked_file(source_root: pathlib.Path, relative_file: str) -> pathlib.Path:
    file_path = (source_root / relative_file).resolve()
    git_env = git_environment(source_root, file_path)
    if not file_path.is_file():
        fail(f"registration file not found: {file_path}")
    result = subprocess.run(
        ["git", "-C", str(file_path.parent), "rev-parse", "--show-toplevel"],
        check=False,
        text=True,
        capture_output=True,
        env=git_env,
    )
    if result.returncode != 0:
        fail(f"registration file is not in a git checkout: {file_path}")
    repo_root = pathlib.Path(result.stdout.strip())
    relative_to_repo = file_path.relative_to(repo_root)
    tracked = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "--error-unmatch", str(relative_to_repo)],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=git_env,
    )
    if tracked.returncode != 0:
        fail(f"registration file is not tracked by git: {file_path}")
    subprocess.run(
        ["git", "-C", str(repo_root), "checkout", "--", str(relative_to_repo)],
        check=True,
        env=git_env,
    )
    return file_path


def main() -> None:
    source_root = pathlib.Path(os.environ["TRUSTY_SOURCE_DIR"]).resolve()
    mode = os.environ["APP_MODE"]
    registration_file = os.environ["REGISTRATION_FILE"]
    if sys.argv[1:] == ["--restore-only"]:
        restore_tracked_file(source_root, registration_file)
        return
    registration_path = restore_tracked_file(source_root, registration_file)
    text = registration_path.read_text()

    if mode == "builtin":
        anchor = os.environ.get("REGISTRATION_ANCHOR", "")
        if not anchor:
            fail("REGISTRATION_ANCHOR is required for builtin apps")
        app_line = f"\t{APP_PATH} \\\n"
        if app_line in text:
            print(f"{APP_PATH} is already registered in {registration_path}")
            return
        if text.count(anchor) != 1:
            fail(
                f"expected exactly one registration anchor {anchor!r} in {registration_path}; "
                "upstream Trusty project files may have changed"
            )
        registration_path.write_text(text.replace(anchor, anchor + app_line, 1))
        return

    if mode == "loadable":
        if APP_PATH in text:
            fail(f"{APP_PATH} is already present in {registration_path} after restoring the tracked file")
        text += f"\n# Added by the image pipeline\nTRUSTY_LOADABLE_USER_TASKS += {APP_PATH}\n"
        if os.environ.get("TRUSTY_SIGNING_KIND", "") == "none":
            # Without a key ID, Trusty's build leaves the package unsigned.
            text += "APPLOADER_SIGN_KEY_ID :=\n"
        else:
            keys_dir = os.environ.get("BUILD_SIGNING_KEYS_DIR", "")
            key_id = os.environ.get("TRUSTY_SIGNING_KEY_ID", "")
            if not keys_dir or not key_id.isdigit():
                fail("signing keys were not prepared for loadable app registration")
            key_path = pathlib.Path(keys_dir).resolve()
            text += (
                f"APPLOADER_SIGN_PRIVATE_KEY_{key_id}_FILE := {key_path / f'privateKey{key_id}.der'}\n"
                f"APPLOADER_SIGN_PUBLIC_KEY_{key_id}_FILE := {key_path / f'publicKey{key_id}.der'}\n"
                f"APPLOADER_SIGN_KEY_ID := {key_id}\n"
            )
        registration_path.write_text(text)
        return

    fail(f"unsupported APP_MODE: {mode}")


if __name__ == "__main__":
    main()
