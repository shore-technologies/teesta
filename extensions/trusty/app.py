#!/usr/bin/env python3
"""The description of a Trusty app: teesta-trusty.toml in the applet checkout.

    app = "my_app"                  # the app is trusty/app/my_app in the applet

    [env]                           # variables for Trusty's build.py
    MY_FEATURE = "true"

    [[crates]]                      # a crate in the applet
    name = "my_lib"
    path = "crates/my_lib"

    [[crates]]                      # a release on crates.io
    name = "smallvec"
    version = "1.13.2"
    sha256 = "<SHA-256 of the .crate file, as in Cargo.lock>"
    rules = "trusty/vendor/smallvec"

    [[crates]]                      # a commit of a Git repository
    name = "other"
    git = "https://example.com/repo.git"
    rev = "<full commit>"
    subdir = "crates/other"

Trusty builds with its own make rules, so every crate needs a rules.mk: a
crate in the applet and a Git crate bring their own, or name a directory of
the applet with `rules`, whose files are laid over the crate; a crates.io
release always names one.

A loadable app is signed as the file says:

    [signing]                       # a key pair of your own, in the applet
    private_key = "keys/privateKey0.der"
    public_key = "keys/publicKey0.der"
    key_id = 0                      # the key slot of the apploader, 0 to 255

    [signing]                       # or one of the two named choices
    key = "nxp-development"         # NXP's published development key
    key = "none"                    # an unsigned app

One file can describe several builds. A table under `variant` holds what one
of them adds: its `env`, `crates` and `signing` are laid over the entries of
the top level, which apply to every build. A crate of a variant replaces the
crate of the same name; a key in a variant replaces the key of the top level.

    default_variant = "dev"         # the variant of a build that names none

    [variant.dev.signing]
    key = "nxp-development"

    [variant.release.signing]
    private_key = "keys/release.der"
    public_key = "keys/release.pub.der"

Commands:
  load APPLET FILE OUT [VARIANT]
                             check FILE (relative to APPLET), lay the variant
                             over the top level and write the result as JSON
  get CONFIG NAME            print one value: app, app-path, file, variant,
                             variants, signing-kind, signing-key-id,
                             signing-private-key or signing-public-key
  env CONFIG                 print the build variables as NAME=VALUE lines
  stage CONFIG APPLET LIBRARIES WORK OUT
                             put every crate under LIBRARIES and write what
                             was used to OUT
  inputs RECORD              print name, kind, reference and digest of each
                             crate, tab-separated
"""

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request

DEFAULT_REGISTRY = "https://static.crates.io/crates"
MAX_CRATE_BYTES = 256 * 1024 * 1024
NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
TOP_LEVEL = {"app", "app_path", "env", "crates", "signing", "variant", "default_variant"}
VARIANT_KEYS = {"env", "crates", "signing"}
SIGNING_KEYS = {"key", "private_key", "public_key", "key_id"}
# The ways to sign that have a name; a key pair of the applet is the third.
SIGNING_CHOICES = ("nxp-development", "none")
KEY_SOURCE = ("key", "private_key", "public_key")
CRATE_KEYS = {
    "path": {"name", "path", "rules"},
    "registry": {"name", "package", "version", "sha256", "rules"},
    "git": {"name", "git", "rev", "subdir", "rules"},
}


def die(message):
    print(f"[images] ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def relative_path(value, what, allow_empty=False):
    """A path inside the applet: relative, and without a step out of it."""
    if not isinstance(value, str) or (not value and not allow_empty):
        die(f"{what} must be a path in the applet")
    path = pathlib.PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or "\n" in value:
        die(f"{what} must be a path in the applet, got: {value}")
    return "" if value in ("", ".") else path.as_posix()


def text(table, key, what, pattern=None, required=True):
    value = table.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value:
        die(f"{what} needs {key} as a text value")
    if pattern is not None and not pattern.match(value):
        die(f"{what} has an invalid {key}: {value}")
    return value


def load_crate(index, table):
    if not isinstance(table, dict):
        die(f"crates entry {index} is not a table")
    name = text(table, "name", f"crates entry {index}", NAME)
    what = f"crate {name}"
    kinds = [kind for kind, key in (("path", "path"), ("registry", "version"), ("git", "git")) if key in table]
    if len(kinds) != 1:
        die(f"{what} needs exactly one source: path (a directory of the applet), version (a crates.io release) or git (a repository)")
    kind = kinds[0]
    unknown = sorted(set(table) - CRATE_KEYS[kind])
    if unknown:
        die(f"{what} has keys that a {kind} crate does not take: {', '.join(unknown)}")
    crate = {"name": name, "kind": kind}
    if "rules" in table:
        crate["rules"] = relative_path(table["rules"], f"rules of {what}")
    if kind == "path":
        crate["path"] = relative_path(table["path"], f"path of {what}")
    elif kind == "registry":
        crate["package"] = text(table, "package", what, NAME, required=False) or name
        crate["version"] = text(table, "version", what, VERSION)
        crate["sha256"] = text(table, "sha256", what, required=False)
        if crate["sha256"] is None or not SHA256.match(crate["sha256"].lower()):
            die(f"{what} needs sha256, the SHA-256 of {crate['package']}-{crate['version']}.crate as 64 hexadecimal digits")
        crate["sha256"] = crate["sha256"].lower()
        if "rules" not in crate:
            die(f"{what} needs rules, the directory of the applet that holds its rules.mk")
    else:
        crate["git"] = text(table, "git", what)
        if crate["git"].startswith("-") or any(c.isspace() for c in crate["git"]):
            die(f"{what} has an invalid git repository: {crate['git']}")
        crate["rev"] = text(table, "rev", what).lower()
        if not COMMIT.match(crate["rev"]):
            die(f"{what} needs rev as a full commit hash, got: {table['rev']}")
        crate["subdir"] = relative_path(table.get("subdir", ""), f"subdir of {what}", allow_empty=True)
    return crate


def load_env(env, where):
    if not isinstance(env, dict):
        die(f"{where} must be a table of NAME = VALUE")
    variables = {}
    for name, value in env.items():
        if not VARIABLE.match(name):
            die(f"{where} has an invalid variable name: {name}")
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif isinstance(value, int):
            value = str(value)
        if not isinstance(value, str) or "\n" in value:
            die(f"{where}: {name} must be one line of text, a number or true/false")
        variables[name] = value
    return variables


def load_crates(crates, where, file):
    if not isinstance(crates, list):
        die(f"{where} must be a list of [[{where.split()[0]}]] tables")
    loaded = [load_crate(index + 1, table) for index, table in enumerate(crates)]
    names = [crate["name"] for crate in loaded]
    for name in names:
        if names.count(name) > 1:
            die(f"crate {name} is listed more than once in {file}")
    return loaded


def load_signing(table, where):
    """One signing table as written: any of its keys, each checked alone."""
    if not isinstance(table, dict):
        die(f"{where} must be a table")
    unknown = sorted(set(table) - SIGNING_KEYS)
    if unknown:
        die(f"{where} has unknown keys: {', '.join(unknown)}; it takes key, private_key, public_key and key_id")
    signing = {}
    if "key" in table:
        if "private_key" in table or "public_key" in table:
            die(f"{where} names both key and key files: use key = \"nxp-development\" or key = \"none\", or private_key and public_key")
        if table["key"] not in SIGNING_CHOICES:
            die(f"{where}: key must be nxp-development or none, got: {table['key']}; a key pair of your own is named with private_key and public_key")
        signing["key"] = table["key"]
    for name in ("private_key", "public_key"):
        if name in table:
            signing[name] = relative_path(table[name], f"{name} in {where}")
            if not signing[name]:
                die(f"{name} in {where} must name a file of the applet, got: {table[name]}")
    if "key_id" in table:
        key_id = table["key_id"]
        if isinstance(key_id, bool) or not isinstance(key_id, int) or not 0 <= key_id <= 255:
            die(f"{where}: key_id must be a number from 0 to 255, got: {key_id}")
        signing["key_id"] = key_id
    return signing


def inside(path, directory):
    """Whether a path of the applet lies in a directory of the applet."""
    if directory == "":
        return True
    return pathlib.PurePosixPath(path).is_relative_to(pathlib.PurePosixPath(directory))


def resolve_signing(top, variant, where, app_path, crates):
    """The signing of the build: the table of the variant over the top level."""
    merged = dict(top)
    if any(name in variant for name in KEY_SOURCE):
        for name in KEY_SOURCE:
            merged.pop(name, None)
    merged.update(variant)
    key_id = merged.get("key_id", 0)
    if "key" in merged:
        kind = merged["key"]
        if kind == "nxp-development" and key_id != 0:
            die(f"{where}: NXP's development key is key 0, got key_id = {key_id}")
        return {"kind": kind, "key_id": key_id}
    if "private_key" not in merged and "public_key" not in merged:
        # Nothing names a key; a build that signs stops with the choices.
        return {"kind": "", "key_id": key_id}
    for name in ("private_key", "public_key"):
        if name not in merged:
            die(f"{where} names one key file: a key pair needs private_key and public_key")
    if merged["private_key"] == merged["public_key"]:
        die(f"{where}: private_key and public_key name the same file")
    # The app and its crates are copied into the Trusty source tree, which is
    # kept between builds; a key must not travel with them.
    copied = [("the app directory", app_path)]
    for crate in crates:
        if crate["kind"] == "path":
            copied.append((f"the crate {crate['name']}", crate["path"]))
        if "rules" in crate:
            copied.append((f"the rules of the crate {crate['name']}", crate["rules"]))
    for name in ("private_key", "public_key"):
        for what, directory in copied:
            if inside(merged[name], directory):
                die(
                    f"{where}: {name} {merged[name]} lies in {what} ({directory or '.'}), which is copied into the Trusty source tree; "
                    "keep the key files in a directory of their own"
                )
    return {"kind": "caller", "key_id": key_id, "private_key": merged["private_key"], "public_key": merged["public_key"]}


def load(applet, file, out, selected=""):
    applet = pathlib.Path(applet)
    file = relative_path(file, "trusty_config")
    path = applet / file
    if not path.is_file():
        die(
            f"the applet has no {file}: describe the app there, at least with app = \"NAME\" for the app in trusty/app/NAME; "
            "--setting trusty_config=PATH names another file of the applet"
        )
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        die(f"{file} is not valid TOML: {error}")
    unknown = sorted(set(document) - TOP_LEVEL)
    if unknown:
        die(f"{file} has unknown keys: {', '.join(unknown)}; it takes app, app_path, env, crates, signing, variant and default_variant")
    app = document.get("app")
    if not isinstance(app, str) or not app:
        die(f"{file} names no app: add app = \"NAME\" for the app in trusty/app/NAME")
    if not NAME.match(app):
        die(f"app must be a plain directory name, got: {app}")
    app_path = relative_path(document.get("app_path", f"trusty/app/{app}"), "app_path")
    variables = load_env(document.get("env", {}), f"env in {file}")
    crates = load_crates(document.get("crates", []), f"crates in {file}", file)
    signing = load_signing(document.get("signing", {}), f"signing in {file}")

    # Every variant is checked, not only the one that this build selects, so
    # that a mistake in the file shows in the first build.
    tables = document.get("variant", {})
    if not isinstance(tables, dict):
        die(f"variant in {file} must hold one table for each variant, as [variant.NAME.signing]")
    variants = {}
    for name, table in tables.items():
        where = f"variant.{name}"
        if not NAME.match(name):
            die(f"{file} has an invalid variant name: {name}")
        if not isinstance(table, dict):
            die(f"{where} in {file} must be a table")
        unknown = sorted(set(table) - VARIANT_KEYS)
        if unknown:
            die(f"{where} in {file} has unknown keys: {', '.join(unknown)}; a variant takes env, crates and signing")
        variants[name] = {
            "env": load_env(table.get("env", {}), f"{where}.env in {file}"),
            "crates": load_crates(table.get("crates", []), f"{where}.crates in {file}", f"{where} of {file}"),
            "signing": load_signing(table.get("signing", {}), f"{where}.signing in {file}"),
        }
    names = ", ".join(variants) or "none"
    default = document.get("default_variant")
    if default is not None and (not isinstance(default, str) or default not in variants):
        die(f"default_variant in {file} names no variant of the file ({names}), got: {default}")
    selected = selected or default or ""
    if selected and selected not in variants:
        die(f"{file} has no variant {selected}; its variants are: {names}")

    merged = {}
    for name in variants if not selected else [name for name in variants if name != selected] + [selected]:
        variant = variants[name]
        # A crate of the variant takes the place of the crate with its name.
        replaced = {crate["name"]: crate for crate in variant["crates"]}
        merged_crates = [replaced.pop(crate["name"], crate) for crate in crates] + list(replaced.values())
        where = f"variant.{name}.signing in {file}"
        merged = {
            "env": {**variables, **variant["env"]},
            "crates": merged_crates,
            "signing": resolve_signing(signing, variant["signing"], where, app_path, merged_crates),
        }
    if not selected:
        merged = {
            "env": variables,
            "crates": crates,
            "signing": resolve_signing(signing, {}, f"signing in {file}", app_path, crates),
        }
    config = {
        "file": file, "app": app, "app_path": app_path, "variant": selected, "variants": list(variants),
        "env": merged["env"], "crates": merged["crates"], "signing": merged["signing"],
    }
    pathlib.Path(out).write_text(json.dumps(config, indent=2, sort_keys=True) + "\n")


def tree_digest(directory):
    """The digest of a directory, as sha256_tree of images/scripts/lib/common.sh."""
    result = subprocess.run(
        "find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1",
        shell=True, cwd=directory, check=True, capture_output=True, text=True,
    )
    return "sha256:" + result.stdout.strip()


def fetch_release(crate, work):
    registry = os.environ.get("TRUSTY_CRATES_REGISTRY") or DEFAULT_REGISTRY
    package, version = crate["package"], crate["version"]
    url = f"{registry.rstrip('/')}/{package}/{package}-{version}.crate"
    archive = work / f"{package}-{version}.crate"
    request = urllib.request.Request(url, headers={"User-Agent": "teesta (https://teesta.io)"})
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(request, timeout=120) as response, archive.open("wb") as file:
            size = 0
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_CRATE_BYTES:
                    die(f"{url} is larger than {MAX_CRATE_BYTES} bytes")
                digest.update(chunk)
                file.write(chunk)
    except OSError as error:
        die(f"could not download crate {crate['name']} from {url}: {error}")
    if digest.hexdigest() != crate["sha256"]:
        die(f"SHA-256 mismatch for crate {crate['name']} ({url}): got {digest.hexdigest()}, expected {crate['sha256']}")
    unpacked = work / "unpacked"
    unpacked.mkdir()
    top = f"{package}-{version}"
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar.getmembers():
                if pathlib.PurePosixPath(member.name).parts[:1] != (top,):
                    die(f"{package}-{version}.crate holds a file outside {top}/: {member.name}")
            tar.extractall(unpacked, filter="data")
    except (tarfile.TarError, OSError) as error:
        die(f"could not unpack {package}-{version}.crate: {error}")
    if not (unpacked / top).is_dir():
        die(f"{package}-{version}.crate holds no directory {top}/")
    return unpacked / top, url, "sha256:" + crate["sha256"]


def fetch_commit(crate, work):
    repository, rev, subdir = crate["git"], crate["rev"], crate["subdir"]
    checkout = work / "repository"
    source = work / "source"
    checkout.mkdir()
    source.mkdir()
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    subprocess.run(["git", "-C", str(checkout), "init", "-q"], check=True, env=env)
    fetched = subprocess.run(
        ["git", "-C", str(checkout), "fetch", "--quiet", "--depth", "1", "--", repository, rev],
        env=env, capture_output=True, text=True,
    )
    if fetched.returncode != 0:
        die(f"could not fetch commit {rev} of crate {crate['name']} from {repository}: {fetched.stderr.strip()}")
    commit = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "FETCH_HEAD^{commit}"], check=True, env=env, capture_output=True, text=True,
    ).stdout.strip().lower()
    if commit != rev:
        die(f"crate {crate['name']} commit mismatch: requested {rev}, fetched {commit}")
    tree = f"FETCH_HEAD:{subdir}" if subdir else "FETCH_HEAD"
    archive = subprocess.run(["git", "-C", str(checkout), "archive", "--format=tar", tree], env=env, capture_output=True)
    if archive.returncode != 0:
        die(f"crate {crate['name']}: commit {rev} of {repository} has no directory {subdir or '.'}")
    subprocess.run(["tar", "-xf", "-", "-C", str(source)], input=archive.stdout, check=True)
    return source, repository + (f" ({subdir})" if subdir else ""), "git:" + commit


def stage(config_file, applet, libraries, work, out):
    config = json.loads(pathlib.Path(config_file).read_text())
    applet, libraries, work = pathlib.Path(applet), pathlib.Path(libraries), pathlib.Path(work)
    libraries.mkdir(parents=True, exist_ok=True)
    records = []
    for crate in config["crates"]:
        name, kind = crate["name"], crate["kind"]
        crate_work = work / name
        crate_work.mkdir(parents=True)
        record = {"name": name, "source": kind}
        if kind == "path":
            source = applet / crate["path"]
            if not source.is_dir():
                die(f"crate {name}: the applet has no directory {crate['path']}")
            record.update(path=crate["path"], reference=crate["path"], digest=tree_digest(source))
        elif kind == "registry":
            print(f"[images] fetching crate {name} {crate['version']} from the registry", flush=True)
            source, url, digest = fetch_release(crate, crate_work)
            record.update(package=crate["package"], version=crate["version"], url=url, reference=url, digest=digest)
        else:
            print(f"[images] fetching crate {name} at commit {crate['rev']}", flush=True)
            source, reference, digest = fetch_commit(crate, crate_work)
            record.update(repo=crate["git"], commit=crate["rev"], path=crate["subdir"], reference=reference, digest=digest)
        destination = libraries / name
        shutil.rmtree(destination, ignore_errors=True)
        shutil.copytree(source, destination, symlinks=True)
        if "rules" in crate:
            rules = applet / crate["rules"]
            if not rules.is_dir():
                die(f"crate {name}: the applet has no rules directory {crate['rules']}")
            shutil.copytree(rules, destination, symlinks=True, dirs_exist_ok=True)
            record.update(rules=crate["rules"], rules_digest=tree_digest(rules))
        if not (destination / "rules.mk").is_file():
            hint = "" if "rules" in crate else "; name a directory of the applet that holds one with rules"
            die(f"crate {name} has no rules.mk{hint}")
        records.append(record)
    pathlib.Path(out).write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")


def main(arguments):
    command, rest = arguments[0], arguments[1:]
    if command == "load":
        load(*rest)
    elif command == "get":
        config = json.loads(pathlib.Path(rest[0]).read_text())
        signing = config["signing"]
        print({
            "app": config["app"],
            "app-path": config["app_path"],
            "file": config["file"],
            "variant": config["variant"],
            "variants": ", ".join(config["variants"]),
            "signing-kind": signing["kind"],
            "signing-key-id": signing["key_id"],
            "signing-private-key": signing.get("private_key", ""),
            "signing-public-key": signing.get("public_key", ""),
        }[rest[1]])
    elif command == "env":
        for name, value in sorted(json.loads(pathlib.Path(rest[0]).read_text())["env"].items()):
            print(f"{name}={value}")
    elif command == "stage":
        stage(*rest)
    elif command == "inputs":
        kinds = {"path": "dir", "registry": "crate", "git": "git"}
        for record in json.loads(pathlib.Path(rest[0]).read_text()):
            print("\t".join((record["name"], kinds[record["source"]], record["reference"], record["digest"])))
    else:
        die(f"unknown command: {command}")


if __name__ == "__main__":
    main(sys.argv[1:])
