#!/usr/bin/env python3
"""The description of an OP-TEE project: teesta-optee.toml in the payload.

    tas   = ["hello_world/ta"]          # directories with an OP-TEE TA Makefile
    host  = ["hello_world/host"]        # directories with a Makefile of a
                                        # normal-world program; optional
    start = "optee_example_hello_world" # command that /init runs after
                                        # tee-supplicant

    [env]                               # variables for the make of every
    CFG_TEE_TA_LOG_LEVEL = 2            # directory; optional

Every trusted application is signed as the file says, and OP-TEE OS is built
with the public half of that key, so that it loads no other application:

    [signing]                           # a key of your own, in the payload
    private_key = "keys/ta.pem"         # a PEM RSA private key

    [signing]                           # or OP-TEE's development key
    key = "optee-development"           # keys/default_ta.pem of OP-TEE OS,
                                        # which is public

The directories of `tas` and `host` are copied into the build tree with their
paths in the payload, so that a program finds the header of its application
(`../ta/include`). A key must not travel with them: it lies outside of them.

Commands:
  load PAYLOAD FILE OUT      check FILE (relative to PAYLOAD) and write the
                             result as JSON
  get CONFIG NAME            print one value: file, start, signing-kind or
                             signing-private-key
  list CONFIG NAME           print the directories of tas or host, one a line
  env CONFIG                 print the build variables as NAME=VALUE lines
"""

import json
import pathlib
import re
import sys
import tomllib

VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TOP_LEVEL = {"tas", "host", "start", "env", "signing"}
SIGNING_KEYS = {"key", "private_key"}
# The way to sign that has a name; a key of the payload is the other.
SIGNING_CHOICES = ("optee-development",)
# The variables that the build sets itself.
RESERVED = {
    "CROSS_COMPILE", "CROSS_COMPILE64", "CC", "O", "MAKEFLAGS", "MAKELEVEL", "PLATFORM",
    "TA_DEV_KIT_DIR", "TA_SIGN_KEY", "TA_PUBLIC_KEY", "TEEC_EXPORT",
}


def die(message):
    print(f"[images] ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def relative_path(value, what):
    """A path inside the payload: relative, and without a step out of it."""
    if not isinstance(value, str) or not value:
        die(f"{what} must be a path in the payload")
    path = pathlib.PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or "\n" in value:
        die(f"{what} must be a path in the payload, got: {value}")
    return "" if value == "." else path.as_posix()


def inside(path, directory):
    """Whether a path of the payload lies in a directory of the payload."""
    if directory == "":
        return True
    return pathlib.PurePosixPath(path).is_relative_to(pathlib.PurePosixPath(directory))


def load_directories(document, key, file, payload, what, required):
    value = document.get(key)
    if value is None and not required:
        return []
    if not isinstance(value, list) or (required and not value):
        if required:
            die(f"{file} names no trusted application: add {key} = [\"DIRECTORY\"] with the directories that hold an OP-TEE TA Makefile")
        die(f"{key} in {file} must be a list of directories of the payload")
    directories = []
    for entry in value:
        directory = relative_path(entry, f"an entry of {key} in {file}")
        if directory in directories:
            die(f"{key} in {file} lists {entry} more than once")
        if not (payload / directory).is_dir():
            die(f"{key} in {file}: the payload has no directory {entry}")
        if not (payload / directory / "Makefile").is_file():
            die(f"{key} in {file}: {entry} has no Makefile; it must be the directory of {what}")
        directories.append(directory)
    return directories


def load_env(env, where):
    if not isinstance(env, dict):
        die(f"{where} must be a table of NAME = VALUE")
    variables = {}
    for name, value in env.items():
        if not VARIABLE.match(name):
            die(f"{where} has an invalid variable name: {name}")
        if name in RESERVED:
            die(f"{where}: {name} is set by the build and cannot be changed")
        if isinstance(value, bool):
            value = "y" if value else "n"
        elif isinstance(value, int):
            value = str(value)
        if not isinstance(value, str) or "\n" in value:
            die(f"{where}: {name} must be one line of text, a number or true/false")
        variables[name] = value
    return variables


def load_signing(table, where, payload, copied):
    choices = "key = \"optee-development\" for OP-TEE's public development key, or private_key = \"PATH\" for a PEM RSA key of the payload"
    if table is None:
        die(f"{where} is missing: the build signs every trusted application and needs a choice, {choices}")
    if not isinstance(table, dict):
        die(f"{where} must be a table")
    unknown = sorted(set(table) - SIGNING_KEYS)
    if unknown:
        die(f"{where} has unknown keys: {', '.join(unknown)}; it takes key or private_key")
    if "key" in table and "private_key" in table:
        die(f"{where} names both key and private_key: use {choices}")
    if "key" in table:
        if table["key"] not in SIGNING_CHOICES:
            die(f"{where}: key must be optee-development, got: {table['key']}; a key of your own is named with private_key")
        return {"kind": table["key"]}
    if "private_key" not in table:
        die(f"{where} names no key: use {choices}")
    key = relative_path(table["private_key"], f"private_key in {where}")
    if not key:
        die(f"private_key in {where} must name a file of the payload, got: {table['private_key']}")
    # The directories of the applications and programs are copied into the
    # build tree; a key must not travel with them.
    for what, directory in copied:
        if inside(key, directory):
            die(
                f"{where}: private_key {key} lies in {what} ({directory or '.'}), which is copied into the build tree; "
                "keep the key in a directory of its own"
            )
    if not (payload / key).is_file():
        die(f"{where}: the payload has no file {key}")
    return {"kind": "caller", "private_key": key}


def load(payload, file, out):
    payload = pathlib.Path(payload)
    file = relative_path(file, "optee_config")
    path = payload / file
    if not file or not path.is_file():
        die(
            f"the payload has no {file or '.'}: describe the project there, at least with tas = [\"DIRECTORY\"] and a [signing] table; "
            "--setting optee_config=PATH names another file of the payload"
        )
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        die(f"{file} is not valid TOML: {error}")
    unknown = sorted(set(document) - TOP_LEVEL)
    if unknown:
        die(f"{file} has unknown keys: {', '.join(unknown)}; it takes tas, host, start, env and signing")
    tas = load_directories(document, "tas", file, payload, "a trusted application", required=True)
    host = load_directories(document, "host", file, payload, "a normal-world program", required=False)
    for directory in host:
        if directory in tas:
            die(f"{file} lists {directory or '.'} in tas and in host")
    start = document.get("start")
    if not isinstance(start, str) or not start.strip() or "\n" in start:
        die(f"{file} names no start command: add start = \"COMMAND\", one line that /init runs after tee-supplicant")
    variables = load_env(document.get("env", {}), f"env in {file}")
    copied = [("the trusted application", directory) for directory in tas]
    copied += [("the normal-world program", directory) for directory in host]
    signing = load_signing(document.get("signing"), f"signing in {file}", payload, copied)
    config = {"file": file, "tas": tas, "host": host, "start": start.strip(), "env": variables, "signing": signing}
    pathlib.Path(out).write_text(json.dumps(config, indent=2, sort_keys=True) + "\n")


def main(arguments):
    command, rest = arguments[0], arguments[1:]
    if command == "load":
        load(*rest)
        return
    config = json.loads(pathlib.Path(rest[0]).read_text())
    if command == "get":
        print({
            "file": config["file"],
            "start": config["start"],
            "signing-kind": config["signing"]["kind"],
            "signing-private-key": config["signing"].get("private_key", ""),
        }[rest[1]])
    elif command == "list":
        if rest[1] not in ("tas", "host"):
            die(f"unknown list: {rest[1]}")
        for directory in config[rest[1]]:
            print(directory or ".")
    elif command == "env":
        for name, value in sorted(config["env"].items()):
            print(f"{name}={value}")
    else:
        die(f"unknown command: {command}")


if __name__ == "__main__":
    main(sys.argv[1:])
