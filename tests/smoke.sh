#!/usr/bin/env bash
set -euo pipefail

images_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The pipelines find the shared scripts through this variable; in a build
# container the Packer template sets it.
export TEESTA_SCRIPTS_DIR="${images_dir}/images/scripts"
fixtures="${images_dir}/tests/fixtures"
preserve_fixture=false
if [[ -n "${FIXTURE_DIR:-}" ]]; then
  [[ ! -e "$FIXTURE_DIR" ]] || {
    printf 'FIXTURE_DIR must not already exist: %s\n' "$FIXTURE_DIR" >&2
    exit 2
  }
  mkdir -p "$FIXTURE_DIR"
  tmp="$(cd "$FIXTURE_DIR" && pwd)"
  preserve_fixture=true
else
  tmp="$(mktemp -d)"
fi
cleanup() {
  if [[ "$preserve_fixture" != true ]]; then
    rm -rf -- "$tmp"
  else
    printf 'smoke fixture retained at %s\n' "$tmp"
  fi
}
trap cleanup EXIT
trap 'printf "smoke test failed at line %s\n" "$LINENO" >&2' ERR

checks=0
ok() {
  checks=$((checks + 1))
  printf 'ok %d - %s\n' "$checks" "$1"
}

# expect_failure LABEL PATTERN COMMAND...: the command must fail and say PATTERN.
expect_failure() {
  local label="$1" pattern="$2"
  shift 2
  if "$@" > "${tmp}/${label}.log" 2>&1; then
    printf 'pipeline unexpectedly accepted: %s\n' "$label" >&2
    exit 1
  fi
  grep -q -- "$pattern" "${tmp}/${label}.log" || {
    printf 'failure of %s does not mention: %s\n' "$label" "$pattern" >&2
    cat "${tmp}/${label}.log" >&2
    exit 1
  }
  ok "refused: ${label}"
}

# check_output DIR TARGET ARTIFACTS MEASUREMENTS: the output contract.
check_output() {
  (cd "$1" && sha256sum -c SHA256SUMS >/dev/null)
  python3 - "$@" <<'PYEOF'
import hashlib
import json
import pathlib
import re
import sys

output = pathlib.Path(sys.argv[1])
target = sys.argv[2]
artifacts = sys.argv[3].split(",")
declared = [name for name in sys.argv[4].split(",") if name]

manifest = json.loads((output / "manifest.json").read_text())
assert manifest["target"] == target and "pipeline" not in manifest, manifest
assert [item["name"] for item in manifest["artifacts"]] == artifacts, manifest["artifacts"]
for item in manifest["artifacts"]:
    data = (output / item["name"]).read_bytes()
    assert item["sha256"] == hashlib.sha256(data).hexdigest() and item["size"] == len(data), item
assert manifest["inputs"], "manifest records no inputs"
for item in manifest["inputs"]:
    assert item["name"] and re.match(r"(sha256|git):[0-9a-f]+$|[0-9a-f]{7,}$|repo-manifest$", item["digest"]), item
assert any(item["name"] == "payload" for item in manifest["inputs"]), manifest["inputs"]
assert manifest["tools"], "manifest records no tool versions"
assert manifest["measurements"] == "measurements.json"

measurements = json.loads((output / "measurements.json").read_text())
assert measurements["target"] == target and "pipeline" not in measurements, measurements
for name in declared:
    entry = measurements["measurements"][name]
    if entry["status"] == "computed":
        assert re.fullmatch(r"[0-9a-f]+", entry["value"]) and entry["algorithm"] and entry["method"], entry
    else:
        assert entry["status"] == "not-computed" and entry["reason"] and "value" not in entry, entry

summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert set(artifacts) | {"manifest.json", "measurements.json"} <= summed, summed
PYEOF
  ok "output contract: ${2} ($(basename "$1"))"
}

measurement() {
  python3 - "$1" "$2" "$3" <<'PYEOF'
import json
import pathlib
import sys

entry = json.loads(pathlib.Path(sys.argv[1]).read_text())["measurements"][sys.argv[2]]
print(entry.get(sys.argv[3], ""))
PYEOF
}

# The stand-in for QEMU: it states a version, lists the nitro-enclave machine
# and writes the arguments of a boot to FAKE_QEMU_ARGS. The runners find it
# on the PATH under the names of the QEMU binaries.
qemu_bin="${tmp}/qemu-bin"
mkdir -p "$qemu_bin"
cat > "${qemu_bin}/qemu-system-x86_64" <<'QEMUEOF'
#!/bin/sh
case "$*" in
  --version) printf 'QEMU emulator version %s\nCopyright (c) the fixture\n' "${FAKE_QEMU_VERSION:-11.1.2}"; exit 0 ;;
  "-machine help") printf 'microvm              microvm (i386)\nnitro-enclave        AWS Nitro Enclave\n'; exit 0 ;;
esac
printf '%s\n' "$@" > "$FAKE_QEMU_ARGS"
[ -z "${FAKE_QEMU_SLEEP:-}" ] || exec sleep "$FAKE_QEMU_SLEEP"
QEMUEOF
chmod +x "${qemu_bin}/qemu-system-x86_64"
cp "${qemu_bin}/qemu-system-x86_64" "${qemu_bin}/qemu-system-aarch64"

# run_runner LABEL COMMAND...: runs a run-qemu.sh; its status is in
# runner_status, its output in LABEL.out and LABEL.err.
run_runner() {
  local label="$1"
  shift
  runner_status=0
  PATH="${qemu_bin}:${fixtures}/bin:$PATH" "$@" > "${tmp}/${label}.out" 2> "${tmp}/${label}.err" < /dev/null || runner_status=$?
}

# The accelerator that a runner chooses on this machine.
runner_accel=tcg
runner_accelerator='TCG, /dev/kvm is not usable'
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  runner_accel=kvm
  runner_accelerator=KVM
fi

# The tools that a runner needs beside bash and QEMU, and no other: a runner
# that is started with this PATH finds no swtpm, whatever this machine has.
runner_tools="${tmp}/runner-tools"
mkdir -p "$runner_tools" "${runner_tools}-sha256sum" "${tmp}/runner-tmp"
for tool in bash dirname cat sleep mktemp rm; do
  ln -s "$(command -v "$tool")" "${runner_tools}/${tool}"
done
ln -s "$(command -v sha256sum)" "${runner_tools}-sha256sum/sha256sum"
runner_path="${qemu_bin}:${runner_tools}:${runner_tools}-sha256sum"

# The stand-in for swtpm: it writes its arguments to FAKE_SWTPM_ARGS and its
# process ID to FAKE_SWTPM_PID, puts a file into its state directory and
# listens on its control socket until it is stopped.
swtpm_bin="${tmp}/swtpm-bin"
mkdir -p "$swtpm_bin"
{
  printf '#!%s\n' "$(command -v python3)"
  cat <<'SWTPMEOF'
import os
import pathlib
import socket
import sys
import time

arguments = sys.argv[1:]
pathlib.Path(os.environ["FAKE_SWTPM_ARGS"]).write_text("\n".join(arguments) + "\n")
pathlib.Path(os.environ["FAKE_SWTPM_PID"]).write_text(str(os.getpid()))
state = next(argument[len("dir="):] for argument in arguments if argument.startswith("dir="))
pathlib.Path(state, "tpm2-00.permall").write_text("fixture state\n")
control = socket.socket(socket.AF_UNIX)
control.bind(next(argument.split("path=", 1)[1] for argument in arguments if argument.startswith("type=unixio,")))
control.listen(1)
time.sleep(600)
SWTPMEOF
} > "${swtpm_bin}/swtpm"
chmod +x "${swtpm_bin}/swtpm"

# check_runner DIR TARGET TEE FILE: what the run-qemu.sh of every target does
# before it boots FILE. TEE is the TEE that QEMU emulates for the target; it
# is empty for a target that boots outside a TEE.
check_runner() {
  local output="$1" target="$2" tee="$3" file="$4" runner first claim
  runner="${output}/run-qemu.sh"
  first="Booting ${target} under QEMU's emulation of ${tee}: not rooted in hardware"
  claim='not rooted in hardware'
  if [[ -z "$tee" ]]; then
    first="Booting ${target} under QEMU, outside a TEE: nothing is measured"
    claim='nothing is measured'
  fi
  [[ -x "$runner" ]]
  grep -q '  run-qemu.sh$' "${output}/SHA256SUMS"
  # The values of the build are in the script, and nothing of the checkout.
  if grep -q -E -e '@[A-Z_]+@' -e "$images_dir" "$runner"; then
    printf 'run-qemu.sh of %s holds a placeholder or the path of the checkout\n' "$target" >&2
    exit 1
  fi
  if grep -q -e 'sev-snp-guest' -e 'tdx-guest' -e '-accel nitro' -e 'jq ' -e 'python' "$runner"; then
    printf 'run-qemu.sh of %s launches a hardware TEE guest or reads JSON\n' "$target" >&2
    exit 1
  fi
  ok "${target} run-qemu.sh: installed with the values of the build, recorded in SHA256SUMS"

  run_runner "runner-${target}-help" bash "$runner" --help
  [[ "$runner_status" == 0 && ! -s "${tmp}/runner-${target}-help.err" ]]
  for text in 'Usage: run-qemu.sh' '--memory MIB' '--timeout SECONDS' '--qemu PATH' '-- ARGUMENTS' "$claim" 'Exit status: 0 the guest powered off; 1 ' '; 2 usage'; do
    grep -q -F -- "$text" "${tmp}/runner-${target}-help.out"
  done
  ok "${target} run-qemu.sh: --help states the options and the exit statuses"

  run_runner "runner-${target}-unknown" bash "$runner" --nope
  [[ "$runner_status" == 2 && ! -s "${tmp}/runner-${target}-unknown.out" ]]
  grep -q -F -- 'unknown option: --nope' "${tmp}/runner-${target}-unknown.err"
  for option in --memory --timeout; do
    run_runner "runner-${target}-bad-value" bash "$runner" "$option" many
    [[ "$runner_status" == 2 ]]
    grep -q -F -- "${option} takes a number" "${tmp}/runner-${target}-bad-value.err"
  done
  ok "${target} run-qemu.sh: exit status 2 for an unknown option and for a value that is no number"

  rm -rf -- "${output}-modified"
  cp -a "$output" "${output}-modified"
  printf 'x' >> "${output}-modified/${file}"
  run_runner "runner-${target}-modified" bash "${output}-modified/run-qemu.sh"
  [[ "$runner_status" == 1 ]]
  [[ "$(head -n 1 "${tmp}/runner-${target}-modified.out")" == "$first" ]]
  grep -q -F -- "${file} does not match SHA256SUMS" "${tmp}/runner-${target}-modified.err"
  rm -f -- "${output}-modified/SHA256SUMS"
  run_runner "runner-${target}-no-sums" bash "${output}-modified/run-qemu.sh"
  [[ "$runner_status" == 1 ]]
  grep -q -F -- 'no SHA256SUMS beside the script' "${tmp}/runner-${target}-no-sums.err"
  rm -rf -- "${output}-modified"
  ok "${target} run-qemu.sh: its first line, then exit status 1 for a file that does not match SHA256SUMS"

  run_runner "runner-${target}-no-qemu" bash "$runner" --qemu "${tmp}/no-such-qemu"
  [[ "$runner_status" == 1 ]]
  [[ "$(head -n 1 "${tmp}/runner-${target}-no-qemu.out")" == "$first" ]]
  grep -q -F -- "${tmp}/no-such-qemu" "${tmp}/runner-${target}-no-qemu.err"
  grep -q -F -- 'not found' "${tmp}/runner-${target}-no-qemu.err"
  ok "${target} run-qemu.sh: exit status 1 for a QEMU that is not there"
}

# --- target contract --------------------------------------------------------

python3 - "$images_dir" <<'PYEOF'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
required = ("target", "payload_kind", "payload_source", "artifacts", "measurements", "settings")
expected = {"trusty", "nitro", "tdx", "cca", "sev-snp", "cvm", "optee"}
# What a build without --profile makes: every profile (all), none (any), or
# nothing before a profile is chosen (one).
selections = {"sev-snp": "any", "tdx": "any", "nitro": "any", "cca": "all", "optee": "all", "cvm": "all", "trusty": "one"}
targets = sorted((root / "extensions").glob("*/target.pkrvars.hcl"))
assert expected == {path.parent.name for path in targets}, targets
for path in targets:
    text = path.read_text()
    for name in required:
        assert re.search(rf"^{name}\s*=", text, re.M), f"{path} does not declare {name}"
    value = lambda name: re.search(rf'^{name}\s*=\s*"([^"]*)"', text, re.M).group(1)
    assert value("target") == path.parent.name, f"{path}: target does not match its directory"
    assert not re.search(r"^pipeline\s*=", text, re.M), f"{path}: a built-in target is its own pipeline"
    assert (path.parent / "pipeline.sh").is_file(), f"{path}: the target has no pipeline"
    assert (path.parent / "builder.sh").is_file(), f"{path}: the target has no builder"
    builder = (path.parent / "builder.pkrvars.hcl").read_text()
    assert re.search(rf'^target\s*=\s*"{re.escape(path.parent.name)}"', builder, re.M), f"{path}: builder.pkrvars.hcl names another target"
    assert value("payload_kind") in ("dir", "image", "binary"), f"{path}: bad payload_kind"
    for name in ("artifacts", "measurements"):
        assert re.search(rf'^{name}\s*=\s*\[\s*"[^"]+"', text, re.M), f"{path}: {name} is empty"
    # Every target has the qemu profile, which adds run-qemu.sh to the output.
    assert "qemu" in value("profiles").split(","), f"{path}: the target has no qemu profile"
    selection = re.search(r'^profile_selection\s*=\s*"([^"]*)"', text, re.M)
    assert (selection.group(1) if selection else "all") == selections[value("target")], f"{path}: profile_selection"
    assert '"run-qemu.sh"' in re.search(r"^artifacts\s*=\s*\[(.*?)\]", text, re.M | re.S).group(1), f"{path}: run-qemu.sh is no artifact"
    if value("target") == "trusty":
        # The applet is the caller's: its app, crates and build variables are in its own file.
        owned = re.findall(r"^\s*(trusty_config|trusty_crates_registry)\s*=", text, re.M)
        assert not owned, f"{path} presets applet-specific settings: {owned}"
PYEOF
ok "every extensions/*/target.pkrvars.hcl declares the common contract"

python3 - "$images_dir" <<'PYEOF'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
declared = set(re.findall(r'^variable\s+"([^"]+)"', (root / "images/build/variables.pkr.hcl").read_text(), re.M))
required = set()
for path in sorted((root / "extensions").glob("*/target.pkrvars.hcl")):
    text = path.read_text()
    undeclared = set(re.findall(r"^([a-z_]+)\s*=", text, re.M)) - declared
    assert not undeclared, f"{path} sets variables the build template does not declare: {sorted(undeclared)}"
    value = lambda name: (re.search(rf'^{name}\s*=\s*"([^"]*)"', text, re.M) or [None, ""])[1]
    source = value("payload_source")
    if source:
        assert (root / source).exists(), f"{path}: payload_source {source} does not exist"
    elif re.search(r"^payload_required\s*=\s*true$", text, re.M):
        required.add(path.parent.name)
# Every built-in target packages a payload of the caller and nothing else.
assert required == {"tdx", "sev-snp", "nitro", "cca", "cvm", "trusty", "optee"}, required
assert "payload_required" in declared
# The hook example is a test fixture, not part of the embedded or released pipeline.
assert not (root / "examples").exists()
assert (root / "tests/fixtures/extensions/guest-banner/init.sh").is_file()
PYEOF
ok "payload contract: every built-in target needs a payload of the caller and packages nothing of its own"

make_plan() {
  env -u MAKEFLAGS -u MFLAGS -u MAKEOVERRIDES \
    make -n -C "$images_dir" build PACKER=packer PAYLOAD= PAYLOAD_KIND= "$@"
}
make_plan TARGET=tdx PAYLOAD=/srv/payload > "${tmp}/make-own.plan"
grep -q -- '-var "payload_source=/srv/payload"' "${tmp}/make-own.plan"
make_plan TARGET=nitro PAYLOAD_KIND=image PAYLOAD=registry.example/app:1.0 > "${tmp}/make-image.plan"
grep -q -- '-var "payload_kind=image"' "${tmp}/make-image.plan"
ok "make build: passes the payload of the caller and nothing else"

# --- trusty -----------------------------------------------------------------

trusty="${tmp}/trusty"
applet="${tmp}/applet"
registry="${tmp}/crates-registry"
# The key pair of the applet lies in the applet, beside the app and its crates.
keys="${applet}/keys"
fake_bin="${tmp}/bin"
crypto_repo_dir="${tmp}/extra-crate-repo"
bad_crypto_repo_dir="${tmp}/extra-crate-repo-without-rules"
crypto_repo="file://${crypto_repo_dir}"
bad_crypto_repo="file://${bad_crypto_repo_dir}"
cp -R "${fixtures}/trusty/applet" "$applet"
mkdir -p "$trusty" "$keys" "$fake_bin"

# A stand-in for the crate registry: the releases of two crates, as the
# registry serves them.
for release in alpha-1.0.0 beta-0.2.0; do
  mkdir -p "${tmp}/crate-sources/${release}/src" "${registry}/${release%-*}"
  printf '%s\n' '// fixture vendor source' > "${tmp}/crate-sources/${release}/src/lib.rs"
  printf '[package]\nname = "%s"\n' "${release%-*}" > "${tmp}/crate-sources/${release}/Cargo.toml"
  tar -C "${tmp}/crate-sources" -czf "${registry}/${release%-*}/${release}.crate" "$release"
done
alpha_sha256="$(sha256sum "${registry}/alpha/alpha-1.0.0.crate" | cut -d ' ' -f 1)"
beta_sha256="$(sha256sum "${registry}/beta/beta-0.2.0.crate" | cut -d ' ' -f 1)"

python3 - "$fixtures" "$trusty" "$keys" "$crypto_repo_dir" "$bad_crypto_repo_dir" <<'PYEOF'
import pathlib
import shutil
import sys

fixtures, trusty, keys, crypto_repo, bad_crypto_repo = map(pathlib.Path, sys.argv[1:])

(crypto_repo / "crates/extra_crypto/rules.mk").parent.mkdir(parents=True)
(crypto_repo / "crates/extra_crypto/rules.mk").write_text("# fixture Git Trusty rules\n")
(crypto_repo / "crates/extra_crypto/lib.rs").write_text("// fixture Git crate\n")
(bad_crypto_repo / "crates/extra_crypto").mkdir(parents=True)
(bad_crypto_repo / "crates/extra_crypto/lib.rs").write_text("// missing rules fixture\n")
(keys / "privateKey0.der").write_bytes(b"fixture-private-key-not-for-output\n")
(keys / "publicKey0.der").write_bytes(b"fixture-public-key\n")

(trusty / "trusty/device/arm/generic-arm64/project").mkdir(parents=True)
(trusty / "trusty/device/arm/generic-arm64/project/generic-arm-inc.mk").write_text(
    "TRUSTY_BUILTIN_USER_TASKS := \\\n\ttrusty/user/app/example \\\n\n"
)
(trusty / "trusty/device/arm/generic-arm64/project/generic-arm64.mk").write_text(
    "# fixture loadable project\n"
)
build_script = trusty / "trusty/vendor/google/aosp/scripts/build.py"
build_script.parent.mkdir(parents=True)
shutil.copy(fixtures / "trusty/build.py", build_script)
build_script.chmod(0o755)
PYEOF

git -C "$trusty" init -q
git -C "$trusty" config user.email smoke@example.invalid
git -C "$trusty" config user.name "Images smoke test"
git -C "$trusty" config commit.gpgsign false
git -C "$trusty" add trusty/device
git -C "$trusty" commit -qm "fixture project registrations"

for repo_dir in "$crypto_repo_dir" "$bad_crypto_repo_dir"; do
  git -C "$repo_dir" init -q -b fixture-trusty
  git -C "$repo_dir" config user.email smoke@example.invalid
  git -C "$repo_dir" config user.name "Images smoke test"
  git -C "$repo_dir" config commit.gpgsign false
  git -C "$repo_dir" add crates
  git -C "$repo_dir" commit -qm "fixture extra crate source"
done
crypto_commit="$(git -C "$crypto_repo_dir" rev-parse HEAD)"
bad_crypto_commit="$(git -C "$bad_crypto_repo_dir" rev-parse HEAD)"

# write_trusty_app VARIANT: the description of the fixture app in the applet.
# `pinned` is the complete one; the other variants change one thing in it.
write_trusty_app() {
  local variant="$1" app='app = "fixture_ta"' flag='FIXTURE_FEATURE = true'
  local alpha_digest="$alpha_sha256" repo="$crypto_repo" rev="$crypto_commit" git_rules="" top="" more=""
  local key_pair=$'private_key = "keys/privateKey0.der"\npublic_key = "keys/publicKey0.der"'
  local signing=$'[signing]\n'"$key_pair"
  # Two variants over a top level that signs with the key pair of the applet:
  # dev replaces the key; release keeps it, moves it to another key slot,
  # adds a variable, replaces a crate and adds one.
  local variants=$'[variant.dev.signing]\nkey = "nxp-development"\n\n[variant.release.signing]\nkey_id = 3\n\n[variant.release.env]\nFIXTURE_RELEASE = "yes"\n\n[[variant.release.crates]]\nname = "fixture_opt"\npath = "crates/fixture_lib"\n\n[[variant.release.crates]]\nname = "release_only"\npath = "crates/fixture_opt"'
  case "$variant" in
    pinned) ;;
    no-file)
      rm -f -- "${applet}/teesta-trusty.toml"
      return
      ;;
    no-app) app="" ;;
    bad-app) app='app = "../fixture_ta"' ;;
    other-app) app='app = "missing_ta"' ;;
    unknown-key) top='vendor = ["alpha"]' ;;
    bad-variable) flag='"FIXTURE FEATURE" = true' ;;
    branch) rev=fixture-trusty ;;
    unknown-commit) rev="$(printf '0%.0s' {1..40})" ;;
    git-without-rules) repo="$bad_crypto_repo" rev="$bad_crypto_commit" ;;
    git-with-rules) repo="$bad_crypto_repo" rev="$bad_crypto_commit" git_rules='rules = "trusty/rules/extra_crypto"' ;;
    wrong-checksum) alpha_digest="$(printf '0%.0s' {1..64})" ;;
    two-sources) more=$'[[crates]]\nname = "gamma"\npath = "crates/fixture_lib"\nversion = "1.0.0"' ;;
    listed-twice) more=$'[[crates]]\nname = "alpha"\npath = "crates/fixture_lib"' ;;
    path-outside) more=$'[[crates]]\nname = "gamma"\npath = "../outside"' ;;
    registry-without-rules) more=$'[[crates]]\nname = "gamma"\nversion = "1.0.0"\nsha256 = "'"$alpha_sha256"'"' ;;
    nxp-development) signing=$'[signing]\nkey = "nxp-development"' ;;
    unsigned) signing=$'[signing]\nkey = "none"' ;;
    no-signing) signing="" ;;
    key-slot) signing+=$'\nkey_id = 7' ;;
    key-and-files) signing+=$'\nkey = "none"' ;;
    unknown-signing-key) signing=$'[signing]\nkey = "other"' ;;
    unknown-signing-entry) signing+=$'\nalgorithm = "p256"' ;;
    bad-key-slot) signing+=$'\nkey_id = 256' ;;
    one-key-file) signing=$'[signing]\npublic_key = "keys/publicKey0.der"' ;;
    missing-private-key) signing=$'[signing]\nprivate_key = "keys/absent.der"\npublic_key = "keys/publicKey0.der"' ;;
    key-outside) signing=$'[signing]\nprivate_key = "../keys/privateKey0.der"\npublic_key = "keys/publicKey0.der"' ;;
    key-in-app) signing=$'[signing]\nprivate_key = "trusty/app/fixture_ta/privateKey0.der"\npublic_key = "keys/publicKey0.der"' ;;
    key-in-crate) signing=$'[signing]\nprivate_key = "keys/privateKey0.der"\npublic_key = "crates/fixture_lib/publicKey0.der"' ;;
    development-key-slot) signing=$'[signing]\nkey = "nxp-development"\nkey_id = 1' ;;
    variants) more="$variants" ;;
    default-variant) top='default_variant = "dev"' more="$variants" ;;
    unknown-default-variant) top='default_variant = "staging"' more="$variants" ;;
    variants-only) signing="" more="$variants" ;;
    bad-variant) more=$'[variant.dev.signing]\nkey = "nxp-development"\nkey_id = 2' ;;
    unknown-variant-entry) more=$'[variant.dev]\napp = "other_ta"' ;;
    *) printf 'unknown variant of the fixture app: %s\n' "$variant" >&2; exit 2 ;;
  esac
  cat > "${applet}/teesta-trusty.toml" <<TOMLEOF
${app}
${top}

[env]
${flag}

${signing}

[[crates]]
name = "fixture_lib"
path = "crates/fixture_lib"

[[crates]]
name = "fixture_opt"
path = "crates/fixture_opt"

[[crates]]
name = "alpha"
version = "1.0.0"
sha256 = "${alpha_digest}"
rules = "trusty/vendor/alpha"

[[crates]]
name = "beta"
version = "0.2.0"
sha256 = "${beta_sha256}"
rules = "trusty/vendor/beta"

[[crates]]
name = "extra_crypto"
git = "${repo}"
rev = "${rev}"
subdir = "crates/extra_crypto"
${git_rules}

${more}
TOMLEOF
}
mkdir -p "${applet}/trusty/rules/extra_crypto"
printf '# rules of the applet for a crate without its own\n' > "${applet}/trusty/rules/extra_crypto/rules.mk"

run_trusty() {
  local profile="$1" output="$2" variant="$3" kind="${4:-dir}"
  write_trusty_app "$variant"
  # The artifacts and measurements that the target file declares; the
  # pipeline picks those of the profile and its Trusty project.
  TARGET=trusty \
  PIPELINE=trusty \
  PROFILES="$profile" \
  PAYLOAD_KIND="$kind" \
  PAYLOAD_SOURCE="$applet" \
  PAYLOAD_REF=applet \
  TRUSTY_SKIP_SYNC=true \
  CACHE_DIR="$trusty" \
  TRUSTY_CRATES_REGISTRY="file://${registry}" \
  TRUSTY_MANIFEST_URL=fixture://manifest \
  TRUSTY_MANIFEST_BRANCH=fixture-main \
  ARTIFACT_NAMES='lk.bin,lk.elf,run-qemu.sh,{app}.app,{app}.elf' \
  MEASUREMENT_NAMES='sha256:lk.bin,sha256:lk.elf,sha256:{app}.app,sha256:{app}.elf' \
  OUTPUT_DIR="$output" \
  HOST_UID="$(id -u)" \
  HOST_GID="$(id -g)" \
  bash "${images_dir}/extensions/trusty/pipeline.sh"
}

run_trusty qemu "${tmp}/output/trusty-profile-qemu" pinned > "${tmp}/trusty-profile-qemu.log"
git -C "$trusty" diff --exit-code -- trusty/device/arm/generic-arm64/project/generic-arm-inc.mk >/dev/null
[[ -f "${tmp}/output/trusty-profile-qemu/lk.bin" && -f "${tmp}/output/trusty-profile-qemu/lk.elf" ]]
[[ -f "${trusty}/trusty/user/base/lib/alpha/src/lib.rs" ]]
[[ -f "${trusty}/trusty/user/base/lib/alpha/rules.mk" && -f "${trusty}/trusty/user/base/lib/alpha/Cargo.toml" ]]
[[ ! -f "${applet}/trusty/vendor/alpha/src/lib.rs" ]]
ok "trusty builtin: registration restored, registry crates fetched outside the applet and laid under their rules"
check_output "${tmp}/output/trusty-profile-qemu" trusty lk.bin,lk.elf,run-qemu.sh sha256:lk.bin,sha256:lk.elf
[[ "$(measurement "${tmp}/output/trusty-profile-qemu/measurements.json" sha256:lk.bin value)" == \
  "$(sha256sum "${tmp}/output/trusty-profile-qemu/lk.bin" | cut -d ' ' -f 1)" ]]
# The runner is an artifact of the profile, not a measurement of the image.
if grep -q 'run-qemu' "${tmp}/output/trusty-profile-qemu/measurements.json"; then
  printf 'the runner of the qemu profile is recorded as a measurement\n' >&2
  exit 1
fi
grep -q '  BUILD_INFO.txt$' "${tmp}/output/trusty-profile-qemu/SHA256SUMS"
python3 - "${tmp}/output/trusty-profile-qemu/manifest.json" "$crypto_repo" "$crypto_commit" "file://${registry}" "$alpha_sha256" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["trusty"]["profile"] == "qemu"
assert manifest["trusty"]["project"] == "qemu-generic-arm64-test-debug"
assert manifest["trusty"]["app_mode"] == "builtin"
assert "signing_key" not in manifest["trusty"]
assert manifest["trusty"]["app"] == "fixture_ta" and manifest["trusty"]["app_path"] == "trusty/app/fixture_ta"
assert manifest["trusty"]["config"] == "teesta-trusty.toml"
crates = {crate["name"]: crate for crate in manifest["trusty"]["crates"]}
assert list(crates) == ["fixture_lib", "fixture_opt", "alpha", "beta", "extra_crypto"], list(crates)
assert crates["fixture_lib"]["source"] == "path" and crates["fixture_lib"]["path"] == "crates/fixture_lib"
assert crates["fixture_lib"]["digest"].startswith("sha256:")
assert crates["alpha"] == {
    "name": "alpha", "source": "registry", "package": "alpha", "version": "1.0.0",
    "url": sys.argv[4] + "/alpha/alpha-1.0.0.crate", "digest": "sha256:" + sys.argv[5],
    "rules": "trusty/vendor/alpha", "rules_digest": crates["alpha"]["rules_digest"],
}, crates["alpha"]
assert crates["alpha"]["rules_digest"].startswith("sha256:")
assert crates["extra_crypto"] == {
    "name": "extra_crypto", "source": "git", "repo": sys.argv[2], "commit": sys.argv[3],
    "path": "crates/extra_crypto", "digest": "git:" + sys.argv[3],
}, crates["extra_crypto"]
# Every crate is an input of the build, with its digest.
inputs = {item["name"]: item for item in manifest["inputs"]}
assert inputs["crate-alpha"] == {
    "name": "crate-alpha", "kind": "crate", "reference": sys.argv[4] + "/alpha/alpha-1.0.0.crate", "digest": "sha256:" + sys.argv[5],
}, inputs["crate-alpha"]
assert inputs["crate-extra_crypto"]["kind"] == "git" and inputs["crate-extra_crypto"]["digest"] == "git:" + sys.argv[3]
assert inputs["crate-fixture_opt"]["kind"] == "dir" and inputs["crate-fixture_opt"]["digest"] == crates["fixture_opt"]["digest"]
assert [name for name in inputs if name.startswith("crate-")] == [
    "crate-fixture_lib", "crate-fixture_opt", "crate-alpha", "crate-beta", "crate-extra_crypto"]
PYEOF
grep -q "^crate alpha: crate file://${registry}/alpha/alpha-1.0.0.crate (sha256:${alpha_sha256})\$" "${tmp}/output/trusty-profile-qemu/BUILD_INFO.txt"
grep -q "^crate extra_crypto: git ${crypto_repo} (crates/extra_crypto) (git:${crypto_commit})\$" "${tmp}/output/trusty-profile-qemu/BUILD_INFO.txt"
ok "trusty builtin: artifact digests; every crate of the app is recorded with its source and digest"

run_trusty imx95 "${tmp}/output/trusty-profile-imx95-caller-key" pinned > "${tmp}/trusty-profile-imx95-caller-key.log"
git -C "$trusty" diff --exit-code -- trusty/device/arm/generic-arm64/project/generic-arm64.mk >/dev/null
check_output "${tmp}/output/trusty-profile-imx95-caller-key" trusty fixture_ta.app,fixture_ta.elf \
  sha256:fixture_ta.app,sha256:fixture_ta.elf
[[ ! -e "${tmp}/output/trusty-profile-imx95-caller-key/run-qemu.sh" ]]
if grep -q 'run-qemu' "${tmp}/output/trusty-profile-imx95-caller-key/SHA256SUMS" "${tmp}/output/trusty-profile-imx95-caller-key/manifest.json"; then
  printf 'the imx95 profile records the runner of the qemu profile\n' >&2
  exit 1
fi
ok "trusty: run-qemu.sh is an artifact of the qemu profile and not of the imx95 profile"
if find "${tmp}/output" -type f -name '*Key*' -print -quit | grep -q .; then
  printf 'signing key file was copied into output\n' >&2
  exit 1
fi
if grep -R -F -q 'fixture-private-key-not-for-output' "${tmp}/output" "$trusty"; then
  printf 'private key contents were copied into the output or the Trusty source tree\n' >&2
  exit 1
fi
ok "trusty loadable: {app} artifact names follow the app of the description, signing keys stay out of the output and the source tree"

python3 - "${tmp}/output/trusty-profile-imx95-caller-key/manifest.json" "$crypto_commit" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert [crate["commit"] for crate in manifest["trusty"]["crates"] if crate["source"] == "git"] == [sys.argv[2]]
assert [item["reference"] for item in manifest["inputs"] if item["name"] == "signing-public-key"] == ["keys/publicKey0.der"]
assert manifest["trusty"]["signing_key"] == "caller" and manifest["trusty"]["signing_key_id"] == 0
assert "variant" not in manifest["trusty"]
assert manifest["trusty"]["profile"] == "imx95"
assert manifest["trusty"]["project"] == "generic-arm64" and manifest["trusty"]["app_mode"] == "loadable"
PYEOF
ok "trusty loadable: profile, project, signing key and crates in the record"

# The description of the app says how a loadable app is signed: with a key
# pair of the applet, with NXP's published development key, or not at all.
grep -q '^signed with: key ID 0 supplied by the caller (public key sha256:' "${tmp}/output/trusty-profile-imx95-caller-key/BUILD_INFO.txt"
expect_failure trusty-no-signing 'teesta-trusty.toml does not say how the loadable app is signed: under \[signing\], name your key pair with private_key and public_key, or set key = "nxp-development" for NXP.s public development key, or key = "none" for an unsigned app$' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" no-signing
expect_failure trusty-missing-private-key 'signing key not found in the applet: keys/absent.der, which teesta-trusty.toml names' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" missing-private-key
expect_failure trusty-one-key-file 'signing in teesta-trusty.toml names one key file: a key pair needs private_key and public_key' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" one-key-file
expect_failure trusty-key-and-files 'signing in teesta-trusty.toml names both key and key files' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" key-and-files
expect_failure trusty-unknown-signing-key 'signing in teesta-trusty.toml: key must be nxp-development or none, got: other' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" unknown-signing-key
expect_failure trusty-unknown-signing-entry 'signing in teesta-trusty.toml has unknown keys: algorithm; it takes key, private_key, public_key and key_id' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" unknown-signing-entry
expect_failure trusty-bad-key-slot 'signing in teesta-trusty.toml: key_id must be a number from 0 to 255, got: 256' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" bad-key-slot
expect_failure trusty-key-outside 'private_key in signing in teesta-trusty.toml must be a path in the applet, got: ../keys/privateKey0.der' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" key-outside
expect_failure trusty-key-in-app 'private_key trusty/app/fixture_ta/privateKey0.der lies in the app directory (trusty/app/fixture_ta), which is copied into the Trusty source tree' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" key-in-app
expect_failure trusty-key-in-crate 'public_key crates/fixture_lib/publicKey0.der lies in the crate fixture_lib (crates/fixture_lib)' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" key-in-crate
expect_failure trusty-development-key-slot 'NXP.s development key is key 0, got key_id = 1' \
  run_trusty imx95 "${tmp}/output/trusty-refused-signing" development-key-slot
[[ ! -e "${tmp}/output/trusty-refused-signing/manifest.json" ]]
# A build that signs nothing does not need the key files of the description.
run_trusty qemu "${tmp}/output/trusty-qemu-missing-key" missing-private-key > "${tmp}/trusty-qemu-missing-key.log"
run_trusty qemu "${tmp}/output/trusty-qemu-no-signing" no-signing > "${tmp}/trusty-qemu-no-signing.log"
ok "trusty imx95: the description names the key pair of the applet; the qemu profile needs none"

# The key ID is the key slot of the apploader: it reaches the registration,
# the names of the key files and the record.
run_trusty imx95 "${tmp}/output/trusty-key-slot" key-slot > "${tmp}/trusty-key-slot.log"
grep -q '^signed with: key ID 7 supplied by the caller (public key sha256:' "${tmp}/output/trusty-key-slot/BUILD_INFO.txt"
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trusty"]["signing_key_id"])' "${tmp}/output/trusty-key-slot/manifest.json")" == 7 ]]
ok "trusty imx95: key_id selects the key slot"

nxp_pins=(NXP_RELEASE_TAG=fixture-release "NXP_KEY_URL=file://${keys}"
  "NXP_PRIVATE_KEY_SHA256=$(sha256sum "${keys}/privateKey0.der" | cut -d ' ' -f 1)"
  "NXP_PUBLIC_KEY_SHA256=$(sha256sum "${keys}/publicKey0.der" | cut -d ' ' -f 1)")
# trusty_with NAME=VALUE... -- ARGUMENTS: run_trusty with these variables.
trusty_with() {
  local assignments=()
  while [[ "$1" != "--" ]]; do
    assignments+=("$1")
    shift
  done
  shift
  (
    export "${assignments[@]}"
    run_trusty "$@"
  )
}
trusty_with "${nxp_pins[@]}" -- imx95 "${tmp}/output/trusty-profile-imx95-nxp-development" nxp-development \
  > "${tmp}/trusty-profile-imx95-nxp-development.log"
check_output "${tmp}/output/trusty-profile-imx95-nxp-development" trusty fixture_ta.app,fixture_ta.elf \
  sha256:fixture_ta.app,sha256:fixture_ta.elf
grep -q '^signed with: NXP development key ID 0 (release fixture-release); this key is public and not for shipped firmware$' \
  "${tmp}/output/trusty-profile-imx95-nxp-development/BUILD_INFO.txt"
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trusty"]["signing_key"])' "${tmp}/output/trusty-profile-imx95-nxp-development/manifest.json")" == nxp-development ]]
grep -q "WARNING: the app is signed with NXP's published development key, which is public; do not ship this build" "${tmp}/trusty-profile-imx95-nxp-development.log"
if grep -q 'WARNING: the app is' "${tmp}/trusty-profile-imx95-caller-key.log"; then
  printf 'a build signed with the key of the caller warned about its signing\n' >&2
  exit 1
fi
expect_failure trusty-development-key-wrong-digest 'SHA-256 mismatch' \
  trusty_with "${nxp_pins[@]}" "NXP_PRIVATE_KEY_SHA256=$(printf '0%.0s' {1..64})" -- \
  imx95 "${tmp}/output/trusty-nxp-development-wrong-digest" nxp-development
# The pins of the development key do not apply to a key of the caller.
trusty_with "${nxp_pins[@]}" "NXP_PRIVATE_KEY_SHA256=$(printf '0%.0s' {1..64})" -- \
  imx95 "${tmp}/output/trusty-caller-key-with-pins" pinned > "${tmp}/trusty-caller-key-with-pins.log"
python3 - "${images_dir}/extensions/trusty/target.pkrvars.hcl" <<'PYEOF'
import pathlib
import sys

target = pathlib.Path(sys.argv[1]).read_text()
assert 'profiles          = "imx95,qemu"' in target and 'profile_selection = "one"' in target
# The development key is pinned.
for name in ("nxp_key_url", "nxp_private_key_sha256", "nxp_public_key_sha256"):
    assert name in target, name
PYEOF
ok "trusty imx95: key = nxp-development signs with the pinned NXP key, warns and says so in the record"

# An unsigned app: no key reaches the build, and the record says so.
run_trusty imx95 "${tmp}/output/trusty-unsigned" unsigned > "${tmp}/trusty-unsigned.log"
check_output "${tmp}/output/trusty-unsigned" trusty fixture_ta.app,fixture_ta.elf sha256:fixture_ta.app,sha256:fixture_ta.elf
grep -q '^not signed: the apploader of a device refuses this app until it is signed$' "${tmp}/output/trusty-unsigned/BUILD_INFO.txt"
grep -q 'WARNING: the app is not signed; the apploader of a device refuses an unsigned app' "${tmp}/trusty-unsigned.log"
python3 - "${tmp}/output/trusty-unsigned/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["trusty"]["signing_key"] == "none" and "signing_key_id" not in manifest["trusty"], manifest["trusty"]
assert not [item for item in manifest["inputs"] if item["name"] == "signing-public-key"]
PYEOF
ok "trusty imx95: key = none builds an unsigned app and records it"

# Variants: one description for several builds. The top level applies to all
# of them; a variant lays its variables, crates and signing over it.
fixture_env="${trusty}/build-root/build-generic-arm64/fixture-env.txt"
run_trusty imx95 "${tmp}/output/trusty-variant-none" variants > "${tmp}/trusty-variant-none.log"
[[ "$(<"$fixture_env")" == "FIXTURE_FEATURE=true" ]]
python3 - "${tmp}/output/trusty-variant-none/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

trusty = json.loads(pathlib.Path(sys.argv[1]).read_text())["trusty"]
assert "variant" not in trusty and trusty["signing_key"] == "caller" and trusty["signing_key_id"] == 0, trusty
assert [crate["name"] for crate in trusty["crates"]] == ["fixture_lib", "fixture_opt", "alpha", "beta", "extra_crypto"]
PYEOF
TRUSTY_VARIANT=release run_trusty imx95 "${tmp}/output/trusty-variant-release" variants > "${tmp}/trusty-variant-release.log"
[[ "$(<"$fixture_env")" == $'FIXTURE_FEATURE=true\nFIXTURE_RELEASE=yes' ]]
grep -q '^variant: release$' "${tmp}/output/trusty-variant-release/BUILD_INFO.txt"
grep -q '^signed with: key ID 3 supplied by the caller' "${tmp}/output/trusty-variant-release/BUILD_INFO.txt"
python3 - "${tmp}/output/trusty-variant-release/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
trusty = manifest["trusty"]
assert trusty["variant"] == "release" and trusty["signing_key"] == "caller" and trusty["signing_key_id"] == 3, trusty
crates = {crate["name"]: crate for crate in trusty["crates"]}
# The crate of the variant took the place of the one with its name, and the
# new crate of the variant comes last.
assert list(crates) == ["fixture_lib", "fixture_opt", "alpha", "beta", "extra_crypto", "release_only"], list(crates)
assert crates["fixture_opt"]["path"] == "crates/fixture_lib" and crates["release_only"]["path"] == "crates/fixture_opt"
assert any(item["name"] == "crate-release_only" for item in manifest["inputs"])
PYEOF
trusty_with "${nxp_pins[@]}" TRUSTY_VARIANT=dev -- imx95 "${tmp}/output/trusty-variant-dev" variants > "${tmp}/trusty-variant-dev.log"
[[ "$(python3 -c 'import json,sys; t = json.load(open(sys.argv[1]))["trusty"]; print(t["variant"], t["signing_key"])' "${tmp}/output/trusty-variant-dev/manifest.json")" == "dev nxp-development" ]]
ok "trusty: a variant lays its variables, crates and signing over the top level of the description"

trusty_with "${nxp_pins[@]}" -- imx95 "${tmp}/output/trusty-default-variant" default-variant > "${tmp}/trusty-default-variant.log"
[[ "$(python3 -c 'import json,sys; t = json.load(open(sys.argv[1]))["trusty"]; print(t["variant"], t["signing_key"])' "${tmp}/output/trusty-default-variant/manifest.json")" == "dev nxp-development" ]]
TRUSTY_VARIANT=release run_trusty imx95 "${tmp}/output/trusty-default-variant-other" default-variant > "${tmp}/trusty-default-variant-other.log"
[[ "$(python3 -c 'import json,sys; t = json.load(open(sys.argv[1]))["trusty"]; print(t["variant"], t["signing_key"])' "${tmp}/output/trusty-default-variant-other/manifest.json")" == "release caller" ]]
ok "trusty: default_variant names the variant of a build that selects none"

expect_failure trusty-unknown-variant 'teesta-trusty.toml has no variant staging; its variants are: dev, release' \
  trusty_with TRUSTY_VARIANT=staging -- imx95 "${tmp}/output/trusty-refused-variant" variants
expect_failure trusty-variant-of-a-file-without-variants 'teesta-trusty.toml has no variant release; its variants are: none' \
  trusty_with TRUSTY_VARIANT=release -- imx95 "${tmp}/output/trusty-refused-variant" pinned
expect_failure trusty-unknown-default-variant 'default_variant in teesta-trusty.toml names no variant of the file (dev, release), got: staging' \
  run_trusty imx95 "${tmp}/output/trusty-refused-variant" unknown-default-variant
expect_failure trusty-variants-without-signing 'does not say how the loadable app is signed: .*; the variants of the file are: dev, release, and --setting trusty_variant=NAME selects one' \
  run_trusty imx95 "${tmp}/output/trusty-refused-variant" variants-only
# Every variant of the file is checked, also one that the build does not select.
expect_failure trusty-bad-variant 'variant.dev.signing in teesta-trusty.toml: NXP.s development key is key 0, got key_id = 2' \
  run_trusty qemu "${tmp}/output/trusty-refused-variant" bad-variant
expect_failure trusty-unknown-variant-entry 'variant.dev in teesta-trusty.toml has unknown keys: app; a variant takes env, crates and signing' \
  run_trusty qemu "${tmp}/output/trusty-refused-variant" unknown-variant-entry
[[ ! -e "${tmp}/output/trusty-refused-variant/manifest.json" ]]

# A build makes one profile, and the artifacts of the other one do not stay.
cp -a "${tmp}/output/trusty-profile-imx95-caller-key" "${tmp}/output/trusty-switch"
run_trusty qemu "${tmp}/output/trusty-switch" pinned > "${tmp}/trusty-switch.log"
check_output "${tmp}/output/trusty-switch" trusty lk.bin,lk.elf,run-qemu.sh sha256:lk.bin,sha256:lk.elf
if [[ -e "${tmp}/output/trusty-switch/fixture_ta.app" || -e "${tmp}/output/trusty-switch/fixture_ta.elf" ]]; then
  printf 'a qemu build left the artifacts of an earlier imx95 build\n' >&2
  exit 1
fi
run_trusty imx95 "${tmp}/output/trusty-switch" pinned > "${tmp}/trusty-switch-back.log"
check_output "${tmp}/output/trusty-switch" trusty fixture_ta.app,fixture_ta.elf sha256:fixture_ta.app,sha256:fixture_ta.elf
if [[ -e "${tmp}/output/trusty-switch/lk.bin" || -e "${tmp}/output/trusty-switch/run-qemu.sh" ]]; then
  printf 'an imx95 build left the artifacts of an earlier qemu build\n' >&2
  exit 1
fi
expect_failure trusty-no-profile 'target trusty needs a profile: pass --profile imx95 or --profile qemu' \
  run_trusty "" "${tmp}/output/no-profile" pinned
expect_failure trusty-two-profiles 'target trusty builds one profile at a time' \
  run_trusty qemu,imx95 "${tmp}/output/two-profiles" pinned
expect_failure trusty-unknown-profile 'target trusty builds one profile at a time, imx95 or qemu, got: board' \
  run_trusty board "${tmp}/output/unknown-profile" pinned
ok "trusty: one profile per build, chosen by the caller"

# A Git crate without rules of its own takes them from the applet.
run_trusty qemu "${tmp}/output/git-with-rules" git-with-rules > "${tmp}/trusty-git-with-rules.log"
grep -qx '# rules of the applet for a crate without its own' "${trusty}/trusty/user/base/lib/extra_crypto/rules.mk"
python3 - "${tmp}/output/git-with-rules/manifest.json" "$bad_crypto_commit" <<'PYEOF'
import json
import pathlib
import sys

crate = [crate for crate in json.loads(pathlib.Path(sys.argv[1]).read_text())["trusty"]["crates"] if crate["name"] == "extra_crypto"][0]
assert crate["commit"] == sys.argv[2] and crate["rules"] == "trusty/rules/extra_crypto" and crate["rules_digest"].startswith("sha256:"), crate
PYEOF
ok "trusty: a crate takes its rules from a directory of the applet, which is recorded"

expect_failure trusty-git-without-rules 'crate extra_crypto has no rules.mk; name a directory of the applet that holds one with rules' \
  run_trusty qemu "${tmp}/output/trusty-refused" git-without-rules
expect_failure trusty-branch-as-rev 'crate extra_crypto needs rev as a full commit hash, got: fixture-trusty' \
  run_trusty qemu "${tmp}/output/trusty-refused" branch
expect_failure trusty-unknown-commit 'could not fetch commit 0000000000000000000000000000000000000000 of crate extra_crypto' \
  run_trusty qemu "${tmp}/output/trusty-refused" unknown-commit
expect_failure trusty-wrong-checksum "SHA-256 mismatch for crate alpha (file://${registry}/alpha/alpha-1.0.0.crate): got ${alpha_sha256}, expected 0000" \
  run_trusty qemu "${tmp}/output/trusty-refused" wrong-checksum
expect_failure trusty-registry-without-rules 'crate gamma needs rules, the directory of the applet that holds its rules.mk' \
  run_trusty qemu "${tmp}/output/trusty-refused" registry-without-rules
expect_failure trusty-two-sources 'crate gamma needs exactly one source' \
  run_trusty qemu "${tmp}/output/trusty-refused" two-sources
expect_failure trusty-listed-twice 'crate alpha is listed more than once in teesta-trusty.toml' \
  run_trusty qemu "${tmp}/output/trusty-refused" listed-twice
expect_failure trusty-path-outside 'path of crate gamma must be a path in the applet, got: ../outside' \
  run_trusty qemu "${tmp}/output/trusty-refused" path-outside
expect_failure trusty-unknown-key 'teesta-trusty.toml has unknown keys: vendor; it takes app, app_path, env, crates, signing, variant and default_variant' \
  run_trusty qemu "${tmp}/output/trusty-refused" unknown-key
expect_failure trusty-bad-variable 'env in teesta-trusty.toml has an invalid variable name: FIXTURE FEATURE' \
  run_trusty qemu "${tmp}/output/trusty-refused" bad-variable
expect_failure trusty-image-payload 'takes the applet source checkout as a dir payload' \
  run_trusty qemu "${tmp}/output/trusty-refused" pinned image
expect_failure trusty-no-description 'the applet has no teesta-trusty.toml: describe the app there' \
  run_trusty qemu "${tmp}/output/trusty-refused" no-file
expect_failure trusty-no-app 'teesta-trusty.toml names no app: add app = "NAME"' \
  run_trusty qemu "${tmp}/output/trusty-refused" no-app
expect_failure trusty-bad-app 'app must be a plain directory name, got: ../fixture_ta' \
  run_trusty qemu "${tmp}/output/trusty-refused" bad-app
expect_failure trusty-app-without-rules 'the applet has no trusty/app/missing_ta/rules.mk for the app missing_ta that teesta-trusty.toml names' \
  run_trusty qemu "${tmp}/output/trusty-refused" other-app
expect_failure trusty-description-outside 'trusty_config must be a path in the applet, got: ../teesta-trusty.toml' \
  env TRUSTY_CONFIG=../teesta-trusty.toml bash -c "$(declare -f run_trusty write_trusty_app); $(declare -p applet alpha_sha256 beta_sha256 crypto_repo crypto_commit bad_crypto_repo bad_crypto_commit trusty registry keys tmp images_dir); run_trusty qemu '${tmp}/output/trusty-refused' pinned"
[[ ! -e "${tmp}/output/trusty-refused/manifest.json" ]]
# Another file of the applet can hold the description.
write_trusty_app pinned
mkdir -p "${applet}/build"
mv "${applet}/teesta-trusty.toml" "${applet}/build/app.toml"
TRUSTY_CONFIG=build/app.toml bash -c "$(declare -f run_trusty); write_trusty_app() { :; }; $(declare -p applet trusty registry keys tmp images_dir); run_trusty qemu '${tmp}/output/trusty-other-file' pinned" > "${tmp}/trusty-other-file.log"
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trusty"]["config"])' "${tmp}/output/trusty-other-file/manifest.json")" == build/app.toml ]]
rm -rf -- "${applet}/build"
ok "trusty: the description of the app can be another file of the applet"
git -C "$trusty" diff --exit-code -- trusty/device >/dev/null
ok "trusty: registration restored after failed builds"

printf '#!/usr/bin/env bash\nexit 0\n' > "${fake_bin}/repo"
chmod +x "${fake_bin}/repo"
printf 'url=fixture://wrong\nbranch=wrong\n' > "${trusty}/.images-manifest-source"
expect_failure trusty-manifest-mismatch 'source cache manifest mismatch' \
  env PATH="${fake_bin}:$PATH" TRUSTY_SOURCE_DIR="$trusty" \
  TRUSTY_MANIFEST_URL=fixture://manifest TRUSTY_MANIFEST_BRANCH=fixture-main \
  bash "${images_dir}/extensions/trusty/10-sync-source.sh"
rm -f -- "${trusty}/.images-manifest-source"

# The runner of the qemu profile. Trusty's QEMU and its generated runner are
# in the source tree, so run-qemu.sh starts that runner in a container of the
# builder image; the stand-in for Docker runs the command of the container
# here, and the stand-in for Trusty's runner records its arguments.
trusty_qemu="${tmp}/output/trusty-profile-qemu"
trusty_build="${trusty}/build-root/build-qemu-generic-arm64-test-debug"
trusty_first="Booting trusty under QEMU's emulation of Arm TrustZone: not rooted in hardware"
# shellcheck disable=SC2016 # the stand-in expands its own arguments
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$@" > "$(dirname "$0")/run.args"\n' > "${trusty_build}/run"
chmod +x "${trusty_build}/run"
grep -qx 'target=trusty' "${trusty_qemu}/run-qemu.sh"
grep -qx 'project=qemu-generic-arm64-test-debug' "${trusty_qemu}/run-qemu.sh"
grep -qx "builder_image=''" "${trusty_qemu}/run-qemu.sh"
TRUSTY_SOURCE_VOLUME="$trusty" check_runner "$trusty_qemu" trusty 'Arm TrustZone' lk.bin
grep -q -F -- '--builder-image REF' "${tmp}/runner-trusty-help.out"
grep -q -F -- 'TRUSTY_SOURCE_VOLUME' "${tmp}/runner-trusty-help.out"

# A build that was not told its builder image leaves the image to the caller.
: > "${tmp}/trusty-docker.log"
FAKE_DOCKER_LOG="${tmp}/trusty-docker.log" TRUSTY_SOURCE_VOLUME="$trusty" \
  run_runner trusty-runner-no-image bash "${trusty_qemu}/run-qemu.sh"
[[ "$runner_status" == 2 ]]
grep -q -F -- 'the build named no builder image: pass --builder-image REF' "${tmp}/trusty-runner-no-image.err"
[[ ! -s "${tmp}/trusty-docker.log" ]]
printf 'fixture alternate QEMU\n' > "${tmp}/alternate-qemu"
FAKE_DOCKER_LOG="${tmp}/trusty-docker.log" TRUSTY_SOURCE_VOLUME="$trusty" \
  run_runner trusty-runner bash "${trusty_qemu}/run-qemu.sh" --builder-image tee-builder-trusty:fixture \
  --memory 2048 --qemu "${tmp}/alternate-qemu" --timeout 30 -- -d guest_errors
[[ "$runner_status" == 0 ]]
[[ "$(<"${tmp}/trusty-runner.out")" == "$trusty_first" ]]
[[ "$(<"${trusty_build}/run.args")" == "--qemu"$'\n'"${tmp}/alternate-qemu"$'\n--\n-nographic\n-m\n2048\n-d\nguest_errors' ]]
grep -q -F -- "--volume ${trusty}:/workspace/trusty --volume ${trusty_qemu}:/workspace/output:ro --env TRUSTY_QEMU_IN_CONTAINER=true --env TRUSTY_SOURCE_DIR=/workspace/trusty --volume ${tmp}/alternate-qemu:/opt/alternate-qemu:ro tee-builder-trusty:fixture bash /workspace/output/run-qemu.sh --memory 2048 --qemu /opt/alternate-qemu -- -d guest_errors" "${tmp}/trusty-docker.log"
ok "trusty run-qemu.sh: Trusty's runner of the source tree, in the builder image that the caller names"

# The builder image of the build is written into the runner.
BUILDER_IMAGE_REF=tee-builder-trusty:0123456789ab BUILDER_IMAGE_DIGEST="sha256:$(printf '0%.0s' {1..64})" \
  run_trusty qemu "${tmp}/output/trusty-qemu-builder" pinned > "${tmp}/trusty-qemu-builder.log"
check_output "${tmp}/output/trusty-qemu-builder" trusty lk.bin,lk.elf,run-qemu.sh sha256:lk.bin,sha256:lk.elf
grep -qx 'builder_image=tee-builder-trusty:0123456789ab' "${tmp}/output/trusty-qemu-builder/run-qemu.sh"
rm -f -- "${trusty_build}/run.args"
: > "${tmp}/trusty-docker.log"
FAKE_DOCKER_LOG="${tmp}/trusty-docker.log" TRUSTY_SOURCE_VOLUME="$trusty" \
  run_runner trusty-runner-builder bash "${tmp}/output/trusty-qemu-builder/run-qemu.sh"
[[ "$runner_status" == 0 ]]
[[ "$(<"${trusty_build}/run.args")" == $'--\n-nographic' ]]
grep -q -F -- ' tee-builder-trusty:0123456789ab bash /workspace/output/run-qemu.sh --' "${tmp}/trusty-docker.log"
# Without the volume of the build machine, nothing is started.
: > "${tmp}/trusty-docker.log"
FAKE_DOCKER_LOG="${tmp}/trusty-docker.log" run_runner trusty-runner-no-volume bash "${tmp}/output/trusty-qemu-builder/run-qemu.sh"
[[ "$runner_status" == 1 ]]
grep -q -F -- 'the Docker volume tee-trusty-source with the Trusty source tree is not on this machine' "${tmp}/trusty-runner-no-volume.err"
FAKE_DOCKER_LOG="${tmp}/trusty-docker.log" FAKE_DOCKER_VOLUMES=tee-trusty-source \
  run_runner trusty-runner-missing-image bash "${tmp}/output/trusty-qemu-builder/run-qemu.sh" --builder-image missing:latest
[[ "$runner_status" == 1 ]]
grep -q -F -- 'the builder image missing:latest is not on this machine' "${tmp}/trusty-runner-missing-image.err"
if grep -q '^run ' "${tmp}/trusty-docker.log"; then
  printf 'run-qemu.sh of trusty started a container without the builder image or the source volume\n' >&2
  exit 1
fi
ok "trusty run-qemu.sh: the builder image of the build is written into it; it needs that image and the source volume"

# The source tree was built again since: its lk.bin is not the one of the output.
rm -f -- "${trusty_build}/run.args"
cp "${trusty_build}/lk.bin" "${tmp}/trusty-lk.bin"
printf 'fixture:another lk.bin' > "${trusty_build}/lk.bin"
TRUSTY_SOURCE_VOLUME="$trusty" run_runner trusty-runner-other-tree bash "${tmp}/output/trusty-qemu-builder/run-qemu.sh"
cp "${tmp}/trusty-lk.bin" "${trusty_build}/lk.bin"
[[ "$runner_status" == 1 && ! -e "${trusty_build}/run.args" ]]
[[ "$(<"${tmp}/trusty-runner-other-tree.out")" == "$trusty_first" ]]
grep -q -F -- 'lk.bin of the Trusty source tree is not the lk.bin of this output' "${tmp}/trusty-runner-other-tree.err"
ok "trusty run-qemu.sh: refuses a source tree whose lk.bin is not the one that the build recorded"

extension_order_dir="${tmp}/extension-order"
extension_order_target="${tmp}/extension-target"
extension_order_log="${tmp}/extension-order.log"
mkdir -p "${extension_order_dir}/stages" "$extension_order_target" "${tmp}/extension-tmp"
for stage in 10-one 20-two 50-three 60-four; do
  # shellcheck disable=SC2016 # write a runtime command; ORDER_FILE expands when it runs
  printf 'printf "target-%s\\n" >> "$ORDER_FILE"\n' "$stage" > "${extension_order_target}/${stage}.sh"
done
for stage in 05-before 35-between; do
  # shellcheck disable=SC2016 # write a runtime command; ORDER_FILE expands when it runs
  printf 'printf "extension-%s\\n" >> "$ORDER_FILE"\n' "$stage" > "${extension_order_dir}/stages/${stage}.sh"
done
PIPELINE_TMP="${tmp}/extension-tmp" EXTENSIONS_DIR="$extension_order_dir" ORDER_FILE="$extension_order_log" \
  bash -c 'source "$1/images/scripts/lib/common.sh"; run_stages "$2" 10-one.sh 20-two.sh; run_stages "$2" 50-three.sh 60-four.sh' \
  _ "$images_dir" "$extension_order_target"
[[ "$(<"$extension_order_log")" == $'extension-05-before\ntarget-10-one\ntarget-20-two\nextension-35-between\ntarget-50-three\ntarget-60-four' ]]
ok "extensions: stages run before the next higher target stage across split stage lists"

unused_guest_hooks="${tmp}/unused-guest-hooks"
mkdir -p "${unused_guest_hooks}/rootfs" "${tmp}/unused-guest-hooks-tmp"
PIPELINE_TMP="${tmp}/unused-guest-hooks-tmp" EXTENSIONS_DIR="$unused_guest_hooks" PIPELINE=nitro ORDER_FILE="${tmp}/unused-order.log" \
  bash -c 'source "$1/images/scripts/lib/common.sh"; run_stages "$2" 10-one.sh' \
  _ "$images_dir" "$extension_order_target" > "${tmp}/unused-guest-hooks.log"
grep -q 'does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks.log"
for hooks in unused ""; do
  rm -rf "${tmp}/unused-guest-hooks-tmp"
  mkdir -p "${tmp}/unused-guest-hooks-tmp"
  PIPELINE_TMP="${tmp}/unused-guest-hooks-tmp" EXTENSIONS_DIR="$unused_guest_hooks" PIPELINE=external GUEST_HOOKS="$hooks" ORDER_FILE="${tmp}/unused-order.log" \
    bash -c 'source "$1/images/scripts/lib/common.sh"; run_stages "$2" 10-one.sh' \
    _ "$images_dir" "$extension_order_target" > "${tmp}/unused-guest-hooks-${hooks:-default}.log"
done
grep -q 'target pipeline external does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks-unused.log"
if grep -q 'does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks-default.log"; then
  printf 'a pipeline of unknown kind was reported as not using guest hooks\n' >&2
  exit 1
fi
ok "extensions: unused guest hooks are reported by targets without guest rootfs support"

late_extension="${tmp}/late-extension"
mkdir -p "${late_extension}/stages"
printf 'true\n' > "${late_extension}/stages/65-too-late.sh"
# shellcheck disable=SC2016 # the sourced code is evaluated by the child shell
expect_failure extension-stage-too-late 'did not run before the target pipeline' \
  env PIPELINE_TMP="${tmp}/extension-tmp" EXTENSIONS_DIR="$late_extension" \
  bash -c 'source "$1/images/scripts/lib/common.sh"; verify_extension_stages' _ "$images_dir"

# --- nitro ------------------------------------------------------------------

run_nitro() {
  local output="$1" kind="$2" source="$3" profiles="${4:-}" parent="${5:-}"
  PATH="${fixtures}/bin:$PATH" \
  FAKE_DOCKER_LOG="${tmp}/docker.log" \
  TARGET=nitro \
  PIPELINE=nitro \
  PROFILES="$profiles" \
  PAYLOAD_KIND="$kind" \
  PAYLOAD_SOURCE="$source" \
  PAYLOAD_REF="$(basename "$source")" \
  PARENT_CONFIG_DIR="$parent" \
  ARTIFACT_NAMES=enclave.eif,build.json,pcrs.json,run-qemu.sh,emulator.Dockerfile \
  MEASUREMENT_NAMES=PCR0,PCR1,PCR2 \
  OUTPUT_DIR="$output" \
  HOST_UID="$(id -u)" \
  HOST_GID="$(id -g)" \
  bash "${images_dir}/extensions/nitro/pipeline.sh"
}

run_nitro "${tmp}/output/nitro" image registry.example/app:1.0 > "${tmp}/nitro.log"
check_output "${tmp}/output/nitro" nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/output/nitro/enclave.eif")" == 'fixture-eif:registry.example/app:1.0' ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR0 value)" == *0a00 ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR2 value)" == *0a02 ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR8 method)" == *'not signed'* ]]
[[ ! -e "${tmp}/output/nitro/run-qemu.sh" && ! -e "${tmp}/output/nitro/emulator.Dockerfile" ]]
ok "nitro: EIF from an image payload, PCR0/1/2 recorded from nitro-cli, no emulator files without the qemu profile"

run_nitro "${tmp}/output/nitro-emulator-profile" dir "${fixtures}/payload/enclave" qemu "${fixtures}/nitro/parent" \
  > "${tmp}/nitro-emulator-profile.log"
check_output "${tmp}/output/nitro-emulator-profile" nitro \
  enclave.eif,build.json,pcrs.json,run-qemu.sh,emulator.Dockerfile PCR0,PCR1,PCR2
grep -q -- "build -t tee-payload-nitro:build ${fixtures}/payload/enclave" "${tmp}/docker.log"
[[ -x "${tmp}/output/nitro-emulator-profile/run-qemu.sh" ]]
grep -q '  vsock-table.json$' "${tmp}/output/nitro-emulator-profile/SHA256SUMS"
[[ ! -e "${tmp}/output/nitro-emulator-profile/vsock-routes" ]]
# The same payload without the profile: the same enclave image and PCRs, and
# the emulator files of the earlier build are gone from the directory.
cp -a "${tmp}/output/nitro-emulator-profile" "${tmp}/output/nitro-plain"
run_nitro "${tmp}/output/nitro-plain" dir "${fixtures}/payload/enclave" "" "${fixtures}/nitro/parent" > "${tmp}/nitro-plain.log"
check_output "${tmp}/output/nitro-plain" nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
for file in enclave.eif build.json pcrs.json measurements.json; do
  cmp -s "${tmp}/output/nitro-plain/${file}" "${tmp}/output/nitro-emulator-profile/${file}"
done
[[ "$(measurement "${tmp}/output/nitro-plain/measurements.json" PCR0 value)" == "$(measurement "${tmp}/output/nitro-emulator-profile/measurements.json" PCR0 value)" ]]
[[ ! -e "${tmp}/output/nitro-plain/run-qemu.sh" && ! -e "${tmp}/output/nitro-plain/emulator.Dockerfile" ]]
if grep -q -e 'run-qemu' -e 'emulator' "${tmp}/output/nitro-plain/SHA256SUMS" "${tmp}/output/nitro-plain/manifest.json"; then
  printf 'a nitro build without the qemu profile records the emulator files\n' >&2
  exit 1
fi
expect_failure nitro-unknown-profile 'the nitro target has the profile qemu, got: imx95' \
  run_nitro "${tmp}/output/nitro-bad" image registry.example/app:1.0 imx95
ok "nitro qemu profile: runner, emulator image and parent configuration packaged; the enclave image, its PCRs and its measurements are the same without it"

# The runner of the qemu profile, with the values of its build: the target,
# the EIF and the outbound routes of the vsock table.
nitro_qemu="${tmp}/output/nitro-emulator-profile"
nitro_first="Booting nitro under QEMU's emulation of AWS Nitro Enclaves: not rooted in hardware"
grep -qx 'target=nitro' "${nitro_qemu}/run-qemu.sh"
grep -qx 'eif_name=enclave.eif' "${nitro_qemu}/run-qemu.sh"
grep -qx "outbound_routes=('8001 host.example 443')" "${nitro_qemu}/run-qemu.sh"
run_nitro "${tmp}/output/nitro-qemu-no-parent" image registry.example/app:1.0 qemu > "${tmp}/nitro-qemu-no-parent.log"
grep -qx 'outbound_routes=()' "${tmp}/output/nitro-qemu-no-parent/run-qemu.sh"
mkdir -p "${tmp}/nitro-bad-parent"
printf '{"host.example": 8001}\n' > "${tmp}/nitro-bad-parent/vsock-table.json"
expect_failure nitro-bad-vsock-table 'is not HOST:PORT and a vsock port' \
  run_nitro "${tmp}/output/nitro-bad" image registry.example/app:1.0 qemu "${tmp}/nitro-bad-parent"
# The image of emulator.Dockerfile runs the script of the output that is
# mounted into it, so it holds the values of no build.
grep -qx 'ENTRYPOINT \["bash", "/output/run-qemu.sh"\]' "${nitro_qemu}/emulator.Dockerfile"
if grep -q -E '^(COPY|ADD) [^-]' "${nitro_qemu}/emulator.Dockerfile"; then
  printf 'emulator.Dockerfile copies files of a build into the image\n' >&2
  exit 1
fi
check_runner "$nitro_qemu" nitro 'AWS Nitro Enclaves' enclave.eif
FAKE_QEMU_VERSION=9.1.0 run_runner nitro-runner-old-qemu bash "${nitro_qemu}/run-qemu.sh"
[[ "$runner_status" == 1 ]]
grep -q -F -- 'is QEMU 9.1: the boot needs 9.2 or later' "${tmp}/nitro-runner-old-qemu.err"
ok "nitro run-qemu.sh: exit status 1 for a QEMU that is too old"

# The boot itself needs KVM, as the nitro-enclave machine does. The stand-ins
# for vhost-device-vsock and socat take the place of the vsock plumbing.
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  mkdir -p "${tmp}/nitro-bin"
  cat > "${tmp}/nitro-bin/vhost-device-vsock" <<'VSOCKEOF'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_VSOCK_LOG"
socket="${2#*socket=}"
exec python3 -c 'import socket, sys, time; listener = socket.socket(socket.AF_UNIX); listener.bind(sys.argv[1]); time.sleep(120)' "${socket%%,*}"
VSOCKEOF
  cat > "${tmp}/nitro-bin/socat" <<'SOCATEOF'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_VSOCK_LOG"
exec sleep 120
SOCATEOF
  chmod +x "${tmp}/nitro-bin/vhost-device-vsock" "${tmp}/nitro-bin/socat"
  FAKE_QEMU_SLEEP=1 PATH="${tmp}/nitro-bin:$PATH" FAKE_VSOCK_LOG="${tmp}/nitro-vsock.log" FAKE_QEMU_ARGS="${tmp}/nitro-qemu.args" \
    run_runner nitro-runner bash "${nitro_qemu}/run-qemu.sh" --memory 2048 --timeout 30 -- -d guest_errors
  [[ "$runner_status" == 0 ]]
  [[ "$(<"${tmp}/nitro-runner.out")" == "$nitro_first" ]]
  nitro_args="$(tr '\n' ' ' < "${tmp}/nitro-qemu.args")"
  [[ "$nitro_args" == "-M nitro-enclave,vsock=c,id=tee-nitro-emulator -kernel ${nitro_qemu}/enclave.eif -m 2048 -smp 2 -enable-kvm -cpu host "*" -serial file:${nitro_qemu}/console.log -chardev socket,id=c,path="*" -d guest_errors " ]]
  if grep -q -e 'sev-snp-guest' -e 'tdx-guest' -e 'accel' "${tmp}/nitro-qemu.args"; then
    printf 'run-qemu.sh of nitro launches a guest of a hardware TEE\n' >&2
    exit 1
  fi
  grep -q 'guest-cid=16,socket=.*,forward-cid=1,forward-listen=8080$' "${tmp}/nitro-vsock.log"
  grep -qx 'VSOCK-LISTEN:9000,reuseaddr,fork EXEC:cat' "${tmp}/nitro-vsock.log"
  grep -qx 'VSOCK-LISTEN:8001,reuseaddr,fork TCP:host.example:443' "${tmp}/nitro-vsock.log"
  grep -q '^TCP-LISTEN:18080,bind=127.0.0.1,reuseaddr,fork ' "${tmp}/nitro-vsock.log"
  [[ -f "${nitro_qemu}/console.log" ]]
  FAKE_QEMU_SLEEP=60 PATH="${tmp}/nitro-bin:$PATH" FAKE_VSOCK_LOG="${tmp}/nitro-vsock.log" FAKE_QEMU_ARGS="${tmp}/nitro-qemu.args" \
    run_runner nitro-runner-timeout bash "${nitro_qemu}/run-qemu.sh" --timeout 1
  [[ "$runner_status" == 1 ]]
  grep -q -F -- 'the guest did not power off within 1 seconds' "${tmp}/nitro-runner-timeout.err"
  rm -f -- "${nitro_qemu}/console.log"
  ok "nitro run-qemu.sh: the vsock plumbing and QEMU's nitro-enclave machine with the EIF; exit status 0 after the power-off, 1 after the timeout"
else
  printf '# nitro: the boot of run-qemu.sh was not checked here: /dev/kvm is not usable\n'
fi

printf 'fixture enclave binary\n' > "${tmp}/enclave-binary"
chmod +x "${tmp}/enclave-binary"
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-binary.Dockerfile" \
  run_nitro "${tmp}/output/nitro-binary" binary "${tmp}/enclave-binary" > "${tmp}/nitro-binary.log"
check_output "${tmp}/output/nitro-binary" nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/nitro-binary.Dockerfile")" == $'FROM scratch\nCOPY payload /payload\nCMD ["/payload"]' ]]
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-args.Dockerfile" PAYLOAD_ARGS='version --plain "quoted"' \
  run_nitro "${tmp}/output/nitro-args" binary "${tmp}/enclave-binary" > "${tmp}/nitro-args.log"
check_output "${tmp}/output/nitro-args" nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/nitro-args.Dockerfile")" == $'FROM scratch\nCOPY payload /payload\nCMD ["/payload", "version", "--plain", "\\"quoted\\""]' ]]
ok "nitro: binary payload wrapped in a scratch image, PAYLOAD_ARGS appended to its CMD"

expect_failure nitro-missing-image 'payload image not found' \
  run_nitro "${tmp}/output/nitro-bad" image missing:latest
expect_failure nitro-no-dockerfile 'payload directory has no Dockerfile' \
  run_nitro "${tmp}/output/nitro-bad" dir "${fixtures}/payload/no-dockerfile"
expect_failure nitro-not-executable 'payload binary is not executable' \
  run_nitro "${tmp}/output/nitro-bad" binary "${fixtures}/payload/not-executable/run"
expect_failure nitro-no-payload 'payload_source is not set' \
  run_nitro "${tmp}/output/nitro-bad" dir ""
[[ ! -e "${tmp}/output/nitro-bad/manifest.json" ]]
ok "nitro: refused payloads leave no manifest"

# The enclave image is the payload's image as it is: nothing is added to it.
python3 - "${tmp}/output/nitro/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert [item["name"] for item in manifest["inputs"]] == ["payload"], manifest["inputs"]
assert manifest["payload"]["kind"] == "image", manifest["payload"]
PYEOF
if grep -q -e 'teesta' "${tmp}/nitro-binary.Dockerfile" "${tmp}/nitro-args.Dockerfile"; then
  printf 'the enclave image of a binary payload holds more than the payload\n' >&2
  exit 1
fi
ok "nitro: the enclave image is the payload alone, and the payload is the only recorded input"

# --- tdx --------------------------------------------------------------------

# A synthetic TDVF: one measured firmware page, four unmeasured sections and
# the GUIDed metadata table at the end of the image.
tdvf="${tmp}/tdvf.fd"
python3 - "$tdvf" <<'PYEOF'
import pathlib
import struct
import sys
import uuid

page = bytes(range(256)) * 16
sections = [
    (0, 0x1000, 0xFFFFF000, 0x1000, 0, 1),
    (0x1000, 0x1000, 0xFFFFE000, 0x1000, 1, 0),
    (0, 0, 0x809000, 0x2000, 2, 0),
    (0, 0, 0x80B000, 0x2000, 3, 0),
    (0, 0, 0x900000, 0x1000, 4, 2),
]
descriptor = struct.pack("<4sIII", b"TDVF", 16 + 32 * len(sections), 1, len(sections))
descriptor += b"".join(struct.pack("<IIQQII", *section) for section in sections)
image = bytearray(page + descriptor.ljust(0x1000, b"\0") + bytes(0x1000))
entry = struct.pack("<IH", len(image) - 0x1000, 22) + uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2").bytes_le
footer = struct.pack("<H", len(entry) + 18) + uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d").bytes_le
table = entry + footer
image[len(image) - 0x20 - len(table) : len(image) - 0x20] = table
pathlib.Path(sys.argv[1]).write_bytes(image)
PYEOF

# The module tree stands in for /lib/modules/<version> of the builder. The
# kernel modules of the TEE guest interface go into every image.
guest_modules="${tmp}/guest-modules/6.8.0-fixture"
mkdir -p "${guest_modules}/kernel/drivers/virt/coco/sev-guest"
printf 'fixture module tsm\n' > "${guest_modules}/kernel/drivers/virt/coco/tsm.ko"
printf 'fixture module sev-guest\n' > "${tmp}/sev-guest.ko"
if command -v zstd >/dev/null 2>&1; then
  zstd -q -c "${tmp}/sev-guest.ko" > "${guest_modules}/kernel/drivers/virt/coco/sev-guest/sev-guest.ko.zst"
else
  cp "${tmp}/sev-guest.ko" "${guest_modules}/kernel/drivers/virt/coco/sev-guest/sev-guest.ko"
fi
printf 'fixture module tdx-guest\n' > "${guest_modules}/kernel/drivers/virt/coco/tdx-guest.ko"
run_guest() {
  local target="$1" output="$2" kind="$3" source="$4" artifacts="$5" measurements="$6"
  shift 6
  env PATH="${fixtures}/bin:$PATH" \
    FAKE_DOCKER_ROOTFS="${tmp}/image-rootfs" \
    TARGET="$target" \
    PIPELINE="$target" \
    PAYLOAD_KIND="$kind" \
    PAYLOAD_SOURCE="$source" \
    PAYLOAD_REF="$(basename "$source")" \
    GUEST_KERNEL="${fixtures}/guest/vmlinuz" \
    GUEST_BUSYBOX="${fixtures}/guest/busybox" \
    IMAGE_FORMAT=direct \
    ARTIFACT_NAMES="$artifacts" \
    MEASUREMENT_NAMES="$measurements" \
    OUTPUT_DIR="$output" \
    HOST_UID="$(id -u)" \
    HOST_GID="$(id -g)" \
    GUEST_MODULES_DIR="$guest_modules" \
    "$@" \
    bash "${images_dir}/extensions/${target}/pipeline.sh"
}
initrd_list() {
  gzip -dc "$1" | cpio -t --quiet
}
guest_artifacts=vmlinuz,initrd.cpio.gz,cmdline.txt
tdx_measurements=MRTD,RTMR0,RTMR1,RTMR2

run_guest tdx "${tmp}/output/tdx" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" KERNEL_CMDLINE='console=ttyS0 rdinit=/init fixture=1' > "${tmp}/tdx.log"
check_output "${tmp}/output/tdx" tdx "$guest_artifacts" "$tdx_measurements"
initrd_list "${tmp}/output/tdx/initrd.cpio.gz" > "${tmp}/tdx-initrd.list"
grep -qx 'init' "${tmp}/tdx-initrd.list"
grep -qx 'payload/run' "${tmp}/tdx-initrd.list"
grep -qx 'bin/busybox' "${tmp}/tdx-initrd.list"
gzip -dc "${tmp}/output/tdx/initrd.cpio.gz" | (mkdir -p "${tmp}/tdx-initrd" && cd "${tmp}/tdx-initrd" && cpio -i --quiet init)
grep -qx '/payload/run' "${tmp}/tdx-initrd/init"
[[ "$(<"${tmp}/output/tdx/cmdline.txt")" == 'console=ttyS0 rdinit=/init fixture=1' ]]
cmp -s "${tmp}/output/tdx/vmlinuz" "${fixtures}/guest/vmlinuz"
ok "tdx: payload, busybox and init staged into the initramfs"

banner_extension="${images_dir}/tests/fixtures/extensions/guest-banner"
run_guest tdx "${tmp}/output/tdx-extension" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" EXTENSIONS_DIR="$banner_extension" \
  > "${tmp}/tdx-extension.log"
check_output "${tmp}/output/tdx-extension" tdx "$guest_artifacts" "$tdx_measurements"
grep -q 'extension-guest-banner' "${tmp}/output/tdx-extension/manifest.json"
grep -qx 'guest-banner.txt' "${tmp}/output/tdx-extension/SHA256SUMS" || grep -q 'guest-banner.txt' "${tmp}/output/tdx-extension/SHA256SUMS"
initrd_list "${tmp}/output/tdx-extension/initrd.cpio.gz" | grep -qx 'etc/teesta-banner'
gzip -dc "${tmp}/output/tdx-extension/initrd.cpio.gz" | (mkdir -p "${tmp}/tdx-extension-initrd" && cd "${tmp}/tdx-extension-initrd" && cpio -i --quiet init)
grep -q 'cat /etc/teesta-banner' "${tmp}/tdx-extension-initrd/init"
ok "extensions: builder metadata, manifest input, stage output and guest init/rootfs hooks"

# Known answer for the synthetic TDVF above (cross-checked with virtee/tdx-measure).
[[ "$(measurement "${tmp}/output/tdx/measurements.json" MRTD value)" == \
  "$(python3 "${images_dir}/extensions/tdx/mrtd.py" "$tdvf")" ]]
[[ "$(measurement "${tmp}/output/tdx/measurements.json" MRTD value)" == \
  fafb5f5c4e4f86fca2bc315b35d6b7bf96698ca57a58d810183a9001f1df6bf354817efa64818b462214882d18fffb43 ]]
[[ "$(measurement "${tmp}/output/tdx/measurements.json" RTMR0 status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/tdx/measurements.json" RTMR1 value)" == \
  "$(sha384sum "${tmp}/output/tdx/vmlinuz" | cut -d ' ' -f 1)" ]]
[[ "$(measurement "${tmp}/output/tdx/measurements.json" RTMR2 status)" == computed ]]
ok "tdx: MRTD from the TDVF metadata, RTMR1/RTMR2 from tdx-measure, RTMR0 not-computed"

run_guest tdx "${tmp}/output/tdx-again" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" KERNEL_CMDLINE='console=ttyS0 rdinit=/init fixture=1' > "${tmp}/tdx-again.log"
cmp -s "${tmp}/output/tdx/initrd.cpio.gz" "${tmp}/output/tdx-again/initrd.cpio.gz"
ok "tdx: the initramfs is reproducible"

# A target file of the caller that builds with the pipeline of tdx: the record
# names the target and the pipeline it was built with.
run_guest tdx "${tmp}/output/custom-target" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" TARGET=my-tdx > "${tmp}/custom-target.log"
python3 - "${tmp}/output/custom-target" <<'PYEOF'
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
for name in ("manifest.json", "measurements.json"):
    record = json.loads((output / name).read_text())
    assert record["target"] == "my-tdx" and record["pipeline"] == "tdx", record
PYEOF
ok "records: a target that builds with the pipeline of another target names that pipeline"

run_guest tdx "${tmp}/output/tdx-offline" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="${tmp}/no-such-firmware.fd" PATH="${fake_bin}:$PATH" > "${tmp}/tdx-offline.log"
check_output "${tmp}/output/tdx-offline" tdx "$guest_artifacts" "$tdx_measurements"
for register in MRTD RTMR0 RTMR1 RTMR2; do
  [[ "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" status)" == not-computed ]]
  [[ -n "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" reason)" ]]
  [[ -z "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" value)" ]]
done
ok "tdx: without firmware and tdx-measure every register is not-computed with a reason"

run_guest tdx "${tmp}/output/tdx-not-tdvf" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="${fixtures}/guest/vmlinuz" > "${tmp}/tdx-not-tdvf.log"
[[ "$(measurement "${tmp}/output/tdx-not-tdvf/measurements.json" MRTD status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/tdx-not-tdvf/measurements.json" MRTD reason)" == *'not an OVMF/TDVF image'* ]]
ok "tdx: a firmware without TDVF metadata yields no MRTD"

mkdir -p "${tmp}/image-rootfs/app" "${tmp}/image-rootfs/etc"
printf '#!/bin/sh\necho image payload\n' > "${tmp}/image-rootfs/app/serve"
chmod +x "${tmp}/image-rootfs/app/serve"
run_guest tdx "${tmp}/output/tdx-image" image registry.example/app:1.0 "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" PAYLOAD_ENTRYPOINT=/app/serve PAYLOAD_ARGS='--listen 8080' > "${tmp}/tdx-image.log"
check_output "${tmp}/output/tdx-image" tdx "$guest_artifacts" "$tdx_measurements"
initrd_list "${tmp}/output/tdx-image/initrd.cpio.gz" | grep -qx 'app/serve'
gzip -dc "${tmp}/output/tdx-image/initrd.cpio.gz" | (mkdir -p "${tmp}/tdx-image-initrd" && cd "${tmp}/tdx-image-initrd" && cpio -i --quiet init)
grep -qx '/app/serve --listen 8080' "${tmp}/tdx-image-initrd/init"
ok "tdx: container image payload exported into the initramfs"

printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' > "${tmp}/arm64-binary"
chmod +x "${tmp}/arm64-binary"
expect_failure tdx-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-not-executable 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/not-executable" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-dir 'payload directory not found' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${tmp}/no-such-payload" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-wrong-architecture 'is not built for x86_64' \
  run_guest tdx "${tmp}/output/tdx-bad" binary "${tmp}/arm64-binary" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-image 'payload image not found' \
  run_guest tdx "${tmp}/output/tdx-bad" image missing:latest "$guest_artifacts" "$tdx_measurements" \
  PAYLOAD_ENTRYPOINT=/app/serve
expect_failure tdx-image-without-entrypoint 'an image payload needs PAYLOAD_ENTRYPOINT' \
  run_guest tdx "${tmp}/output/tdx-bad" image registry.example/app:1.0 "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-unknown-kind 'PAYLOAD_KIND must be dir, image or binary' \
  run_guest tdx "${tmp}/output/tdx-bad" tarball "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-artifact 'declared artifact guest.efi was not produced' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},guest.efi" "$tdx_measurements" \
  FIRMWARE="$tdvf"
cp -R "${tmp}/output/tdx" "${tmp}/output/tdx-stale"
expect_failure tdx-stale-output 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx "${tmp}/output/tdx-stale" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" "$tdx_measurements"
[[ ! -e "${tmp}/output/tdx-stale/manifest.json" && ! -e "${tmp}/output/tdx-stale/SHA256SUMS" ]]
expect_failure tdx-missing-measurement 'declared measurements were not recorded: MRSEAM' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "$guest_artifacts" "${tdx_measurements},MRSEAM" \
  FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/tdx-bad/manifest.json" && ! -e "${tmp}/output/tdx-bad/SHA256SUMS" ]]
ok "tdx: refused builds leave no manifest"

# --- sev --------------------------------------------------------------------

run_guest sev-snp "${tmp}/output/sev-snp" binary "${fixtures}/payload/hello/run" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" SEV_VCPUS=2 > "${tmp}/sev.log"
check_output "${tmp}/output/sev-snp" sev-snp "$guest_artifacts" LAUNCH_DIGEST
initrd_list "${tmp}/output/sev-snp/initrd.cpio.gz" | grep -qx 'payload/run'
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST status)" == computed ]]
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST value)" =~ ^[0-9a-f]{96}$ ]]
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST method)" == *'--vcpus 2 --vcpu-type EPYC-v4'* ]]
ok "sev: binary payload staged, launch digest from sev-snp-measure"

# A binary payload is started with its arguments.
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' > "${tmp}/app-linux-amd64"
chmod +x "${tmp}/app-linux-amd64"
run_guest sev-snp "${tmp}/output/sev-args" binary "${tmp}/app-linux-amd64" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" PAYLOAD_ARGS='serve --port 8080' > "${tmp}/sev-args.log"
check_output "${tmp}/output/sev-args" sev-snp "$guest_artifacts" LAUNCH_DIGEST
gzip -dc "${tmp}/output/sev-args/initrd.cpio.gz" |
  (mkdir -p "${tmp}/sev-args-initrd" && cd "${tmp}/sev-args-initrd" && cpio -i -d --quiet init payload/run)
grep -qx '/payload/run serve --port 8080' "${tmp}/sev-args-initrd/init"
cmp -s "${tmp}/sev-args-initrd/payload/run" "${tmp}/app-linux-amd64"
grep -q 'insmod /lib/modules/teesta/sev-guest.ko' "${tmp}/sev-args-initrd/init"
python3 - "${tmp}/output/sev-args/manifest.json" "$(sha256sum "${tmp}/app-linux-amd64" | cut -d ' ' -f 1)" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["payload"] == {"kind": "binary", "reference": "app-linux-amd64"}, manifest["payload"]
payload = [item for item in manifest["inputs"] if item["name"] == "payload"]
assert payload == [
    {"name": "payload", "kind": "binary", "reference": "app-linux-amd64", "digest": "sha256:" + sys.argv[2]}
], payload
# The kernel modules of the guest interface are packaged for the payload;
# the pipeline adds no program of its own.
names = [item["name"] for item in manifest["inputs"]]
assert [name for name in names if name.startswith("module-")] == ["module-tsm", "module-sev-guest"], names
PYEOF
initrd_list "${tmp}/output/sev-args/initrd.cpio.gz" > "${tmp}/sev-args-initrd.list"
grep -qx 'lib/modules/teesta/sev-guest.ko' "${tmp}/sev-args-initrd.list"
ok "sev: binary payload runs with its arguments; the image holds the payload and the modules, nothing else"

# The modules of the SEV-SNP guest interface, the firmware and launch.json.
sev_artifacts="${guest_artifacts},firmware.fd,launch.json"
run_sev_image() {
  local output="$1" kind="$2" source="$3"
  shift 3
  run_guest sev-snp "$output" "$kind" "$source" "$sev_artifacts" LAUNCH_DIGEST FIRMWARE="$tdvf" \
    GUEST_MODULES_DIR="$guest_modules" "$@"
}

run_sev_image "${tmp}/output/sev-modules" binary "${fixtures}/payload/hello/run" SEV_VCPUS=2 > "${tmp}/sev-modules.log"
check_output "${tmp}/output/sev-modules" sev-snp "$sev_artifacts" LAUNCH_DIGEST
initrd_list "${tmp}/output/sev-modules/initrd.cpio.gz" > "${tmp}/sev-modules-initrd.list"
for file in lib/modules/teesta/tsm.ko lib/modules/teesta/sev-guest.ko lib/modules/teesta/modules.list payload/run; do
  grep -qx "$file" "${tmp}/sev-modules-initrd.list"
done
gzip -dc "${tmp}/output/sev-modules/initrd.cpio.gz" | (mkdir -p "${tmp}/sev-modules-initrd" && cd "${tmp}/sev-modules-initrd" &&
  cpio -i -d --quiet init lib/modules/teesta/tsm.ko lib/modules/teesta/sev-guest.ko lib/modules/teesta/modules.list)
cmp -s "${tmp}/sev-modules-initrd/lib/modules/teesta/sev-guest.ko" "${tmp}/sev-guest.ko"
[[ "$(<"${tmp}/sev-modules-initrd/lib/modules/teesta/modules.list")" == $'tsm.ko\nsev-guest.ko' ]]
python3 - "${tmp}/sev-modules-initrd/init" <<'PYEOF'
import pathlib
import sys

lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
order = [
    '/bin/busybox mount -t devtmpfs devtmpfs /dev',
    'error="$(/bin/busybox insmod /lib/modules/teesta/tsm.ko 2>&1)" || echo "tee-guest: tsm.ko not loaded: ${error##*: }"',
    'error="$(/bin/busybox insmod /lib/modules/teesta/sev-guest.ko 2>&1)" || echo "tee-guest: sev-guest.ko not loaded: ${error##*: }"',
    '/payload/run',
    '/bin/busybox poweroff -f',
]
positions = [lines.index(line) for line in order]
assert positions == sorted(positions), f"/init runs its steps in the wrong order: {positions}"
PYEOF
cmp -s "${tmp}/output/sev-modules/firmware.fd" "$tdvf"
python3 - "${tmp}/output/sev-modules" <<'PYEOF'
import hashlib
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
launch = json.loads((output / "launch.json").read_text())
assert launch == {
    "version": 1, "tee": "sev-snp", "firmware": "firmware.fd", "kernel": "vmlinuz", "initrd": "initrd.cpio.gz",
    "cmdline": "cmdline.txt", "vcpus": 2, "cpuModel": "EPYC-v4", "kernelHashes": True,
}, launch
for name in ("firmware", "kernel", "initrd", "cmdline"):
    assert (output / launch[name]).is_file(), name
manifest = json.loads((output / "manifest.json").read_text())
inputs = {item["name"]: item for item in manifest["inputs"]}
assert inputs["module-tsm"]["reference"] == "6.8.0-fixture/kernel/drivers/virt/coco/tsm.ko", inputs["module-tsm"]
assert inputs["module-sev-guest"]["reference"].startswith("6.8.0-fixture/kernel/drivers/virt/coco/sev-guest/sev-guest.ko")
assert inputs["module-sev-guest"]["digest"] == "sha256:" + hashlib.sha256(b"fixture module sev-guest\n").hexdigest()
assert manifest["payload"] == {"kind": "binary", "reference": "run"}, manifest["payload"]
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert {"firmware.fd", "launch.json"} <= summed, summed
PYEOF
[[ "$(measurement "${tmp}/output/sev-modules/measurements.json" LAUNCH_DIGEST method)" == *'--vcpus 2 --vcpu-type EPYC-v4'* ]]
ok "sev: SEV-SNP modules in the initramfs and the manifest, loaded before the payload starts"
ok "sev: firmware and launch.json packaged with the values of the measurement"

run_sev_image "${tmp}/output/sev-modules-again" binary "${fixtures}/payload/hello/run" SEV_VCPUS=2 > "${tmp}/sev-modules-again.log"
cmp -s "${tmp}/output/sev-modules/initrd.cpio.gz" "${tmp}/output/sev-modules-again/initrd.cpio.gz"
cmp -s "${tmp}/output/sev-modules/launch.json" "${tmp}/output/sev-modules-again/launch.json"
ok "sev: the initramfs and launch.json are reproducible"

run_sev_image "${tmp}/output/sev-no-modules" dir "${fixtures}/payload/hello" GUEST_MODULES= > "${tmp}/sev-no-modules.log"
if initrd_list "${tmp}/output/sev-no-modules/initrd.cpio.gz" | grep -q '^lib/modules'; then
  printf 'an empty guest_modules setting still installed modules\n' >&2
  exit 1
fi
initrd_list "${tmp}/output/sev-no-modules/initrd.cpio.gz" | grep -qx 'payload/run'
ok "sev: an empty guest_modules setting installs no modules"

expect_failure sev-module-missing 'kernel module ccp is not installed' \
  run_sev_image "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" GUEST_MODULES=tsm,ccp
expect_failure sev-module-name 'invalid kernel module name' \
  run_sev_image "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" GUEST_MODULES='tsm,../x'
expect_failure sev-modules-dir 'guest kernel modules not found' \
  run_sev_image "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" GUEST_MODULES_DIR="${tmp}/no-such-modules"
expect_failure sev-no-firmware-artifact 'no SEV firmware binary' \
  run_sev_image "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" FIRMWARE="${tmp}/no-such-firmware.fd"
expect_failure sev-launch-without-firmware 'launch.json artifact needs the firmware.fd artifact' \
  run_guest sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},launch.json" LAUNCH_DIGEST FIRMWARE="$tdvf"
expect_failure sev-bad-vcpus 'sev_vcpus must be a positive number' \
  run_sev_image "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" SEV_VCPUS=two PATH="${fake_bin}:$PATH"
expect_failure sev-no-payload 'payload_source is not set' \
  run_guest sev-snp "${tmp}/output/sev-bad" dir "" "$guest_artifacts" LAUNCH_DIGEST FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/sev-bad/manifest.json" && ! -e "${tmp}/output/sev-bad/SHA256SUMS" ]]
ok "sev: refused payloads, modules and launch files leave no manifest"

# The record names the image that the build ran in when the driver of the
# build passes it, and the image that add-on builder scripts were run on.
builder_digest="sha256:$(printf '1%.0s' {1..64})"
base_digest="sha256:$(printf '2%.0s' {1..64})"
manifest_inputs() {
  python3 -c 'import json, sys; print(" ".join("{name}|{kind}|{reference}|{digest}".format(**item) for item in json.load(open(sys.argv[1]))["inputs"] if item["name"].startswith("builder-")))' "$1/manifest.json"
}
[[ -z "$(manifest_inputs "${tmp}/output/sev-modules")" ]]
run_sev_image "${tmp}/output/sev-builder" dir "${fixtures}/payload/hello" \
  BUILDER_IMAGE_REF=ghcr.io/example/teesta/builder-sev-snp:0.1.0 BUILDER_IMAGE_DIGEST="$builder_digest" > "${tmp}/sev-builder.log"
[[ "$(manifest_inputs "${tmp}/output/sev-builder")" == "builder-image|image|ghcr.io/example/teesta/builder-sev-snp:0.1.0|${builder_digest}" ]]
run_sev_image "${tmp}/output/sev-builder-base" dir "${fixtures}/payload/hello" \
  BUILDER_IMAGE_REF=tee-builder-sev-snp:0123456789ab BUILDER_IMAGE_DIGEST="$builder_digest" \
  BUILDER_BASE_REF=ghcr.io/example/teesta/builder-sev-snp:0.1.0 BUILDER_BASE_DIGEST="$base_digest" > "${tmp}/sev-builder-base.log"
[[ "$(manifest_inputs "${tmp}/output/sev-builder-base")" == "builder-base|image|ghcr.io/example/teesta/builder-sev-snp:0.1.0|${base_digest} builder-image|image|tee-builder-sev-snp:0123456789ab|${builder_digest}" ]]
# The builder image does not change the image that is built.
cmp -s "${tmp}/output/sev-builder/initrd.cpio.gz" "${tmp}/output/sev-builder-base/initrd.cpio.gz"
ok "sev: the record names the builder image and its base when the build passes them"
expect_failure sev-builder-no-digest 'the builder image tee-builder-sev-snp:0123456789ab has no SHA-256 digest' \
  run_sev_image "${tmp}/output/sev-bad-builder" dir "${fixtures}/payload/hello" BUILDER_IMAGE_REF=tee-builder-sev-snp:0123456789ab
expect_failure sev-builder-bad-digest 'has no SHA-256 digest' \
  run_sev_image "${tmp}/output/sev-bad-builder" dir "${fixtures}/payload/hello" BUILDER_IMAGE_REF=tee-builder-sev-snp:0123456789ab BUILDER_IMAGE_DIGEST=sha256:present
expect_failure sev-builder-base-no-digest 'the base of the builder image, ghcr.io/example/base:1, has no SHA-256 digest' \
  run_sev_image "${tmp}/output/sev-bad-builder" dir "${fixtures}/payload/hello" BUILDER_IMAGE_REF=tee-builder-sev-snp:0123456789ab \
  BUILDER_IMAGE_DIGEST="$builder_digest" BUILDER_BASE_REF=ghcr.io/example/base:1
expect_failure sev-builder-base-alone 'the base of a builder image is named, ghcr.io/example/base:1, but not the builder image' \
  run_sev_image "${tmp}/output/sev-bad-builder" dir "${fixtures}/payload/hello" BUILDER_BASE_REF=ghcr.io/example/base:1 BUILDER_BASE_DIGEST="$base_digest"
[[ ! -e "${tmp}/output/sev-bad-builder/manifest.json" ]]

# The tdx target carries the modules of the TDX guest interface, and packages the firmware and the launch parameters of its measurements.
tdx_artifacts="${guest_artifacts},firmware.fd,launch.json"
run_tdx_image() {
  local output="$1" kind="$2" source="$3"
  shift 3
  run_guest tdx "$output" "$kind" "$source" "$tdx_artifacts" "$tdx_measurements" FIRMWARE="$tdvf" \
    GUEST_MODULES_DIR="$guest_modules" "$@"
}
run_tdx_image "${tmp}/output/tdx-modules" dir "${fixtures}/payload/hello" > "${tmp}/tdx-modules.log"
(cd "${tmp}/output/tdx-modules" && sha256sum -c SHA256SUMS >/dev/null)
initrd_list "${tmp}/output/tdx-modules/initrd.cpio.gz" > "${tmp}/tdx-modules-initrd.list"
for file in payload/run lib/modules/teesta/tsm.ko lib/modules/teesta/tdx-guest.ko lib/modules/teesta/modules.list; do
  grep -qx "$file" "${tmp}/tdx-modules-initrd.list"
done
if grep -q 'sev-guest' "${tmp}/tdx-modules-initrd.list"; then
  printf 'the tdx image carries the module of another TEE\n' >&2
  exit 1
fi
gzip -dc "${tmp}/output/tdx-modules/initrd.cpio.gz" |
  (mkdir -p "${tmp}/tdx-modules-initrd" && cd "${tmp}/tdx-modules-initrd" && cpio -i -d --quiet init lib/modules/teesta/modules.list)
[[ "$(tr '\n' ' ' < "${tmp}/tdx-modules-initrd/lib/modules/teesta/modules.list")" == 'tsm.ko tdx-guest.ko ' ]]
grep -qx '/payload/run' "${tmp}/tdx-modules-initrd/init"
cmp -s "${tmp}/output/tdx-modules/firmware.fd" "$tdvf"
python3 - "${tmp}/output/tdx-modules" <<'PYEOF'
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
manifest = json.loads((output / "manifest.json").read_text())
assert manifest["payload"] == {"kind": "dir", "reference": "hello"}, manifest["payload"]
names = [item["name"] for item in manifest["inputs"]]
assert names == ["payload", "busybox", "module-tsm", "module-tdx-guest", "kernel", "firmware"], names
launch = json.loads((output / "launch.json").read_text())
assert launch == {
    "version": 1, "tee": "tdx", "firmware": "firmware.fd", "kernel": "vmlinuz", "initrd": "initrd.cpio.gz",
    "cmdline": "cmdline.txt", "vcpus": 1, "minMemoryMiB": 2817,
}, launch
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert {"firmware.fd", "launch.json"} <= summed, summed
PYEOF
ok "tdx: the TDX modules are packaged with the payload, and the pipeline adds no program of its own"

run_tdx_image "${tmp}/output/tdx-launch" dir "${fixtures}/payload/hello" TDX_VCPUS=4 TDX_MIN_MEMORY_MIB=4096 > "${tmp}/tdx-launch.log"
check_output "${tmp}/output/tdx-launch" tdx "$tdx_artifacts" "$tdx_measurements"
python3 - "${tmp}/output/tdx-launch/launch.json" <<'PYEOF'
import json
import sys

launch = json.load(open(sys.argv[1]))
assert launch["vcpus"] == 4 and launch["minMemoryMiB"] == 4096, launch
assert "cpuModel" not in launch and "kernelHashes" not in launch, launch
PYEOF
run_tdx_image "${tmp}/output/tdx-modules-again" dir "${fixtures}/payload/hello" > "${tmp}/tdx-modules-again.log"
cmp -s "${tmp}/output/tdx-modules/initrd.cpio.gz" "${tmp}/output/tdx-modules-again/initrd.cpio.gz"
cmp -s "${tmp}/output/tdx-modules/launch.json" "${tmp}/output/tdx-modules-again/launch.json"
ok "tdx: firmware and launch.json packaged with the parameters of the measurements"

expect_failure tdx-bad-vcpus 'tdx_vcpus must be a positive number' \
  run_tdx_image "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" TDX_VCPUS=none
expect_failure tdx-bad-memory 'tdx_min_memory_mib must be a number of at least 256' \
  run_tdx_image "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" TDX_MIN_MEMORY_MIB=64
expect_failure tdx-missing-module 'kernel module ccp is not installed' \
  run_tdx_image "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" GUEST_MODULES=tsm,ccp
expect_failure tdx-no-firmware-artifact 'no TDVF firmware binary' \
  run_tdx_image "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" FIRMWARE="${tmp}/no-such-firmware.fd"
expect_failure tdx-launch-without-firmware 'launch.json artifact needs the firmware.fd artifact' \
  run_guest tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},launch.json" "$tdx_measurements" FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/tdx-bad/manifest.json" && ! -e "${tmp}/output/tdx-bad/SHA256SUMS" ]]
ok "tdx: refused modules and launch files leave no manifest"

run_guest sev-snp "${tmp}/output/sev-offline" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" PATH="${fake_bin}:$PATH" > "${tmp}/sev-offline.log"
check_output "${tmp}/output/sev-offline" sev-snp "$guest_artifacts" LAUNCH_DIGEST
[[ "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST reason)" == *'sev-snp-measure is not installed'* ]]
[[ -z "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST value)" ]]
ok "sev: without sev-snp-measure the launch digest is not-computed with a reason"

run_guest sev-snp "${tmp}/output/sev-no-firmware" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="${tmp}/no-such-firmware.fd" > "${tmp}/sev-no-firmware.log"
[[ "$(measurement "${tmp}/output/sev-no-firmware/measurements.json" LAUNCH_DIGEST reason)" == *'no SEV firmware binary'* ]]
ok "sev: without firmware the launch digest is not-computed with a reason"

expect_failure sev-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" LAUNCH_DIGEST
expect_failure sev-bad-format 'IMAGE_FORMAT must be direct or uki' \
  run_guest sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  IMAGE_FORMAT=qcow2

# --- run-qemu.sh of sev-snp and tdx ------------------------------------------

# The qemu profile of sev-snp and tdx adds run-qemu.sh, which boots the kernel
# and the initramfs under QEMU outside a TEE. The target file declares the
# script as an artifact; a build without the profile leaves it out.
same_files() {
  local first="$1" second="$2" file
  shift 2
  for file in "$@"; do
    cmp -s "${first}/${file}" "${second}/${file}" || { printf '%s differs with and without the qemu profile\n' "$file" >&2; exit 1; }
  done
}
no_runner() {
  [[ ! -e "${1}/run-qemu.sh" ]]
  if grep -q 'run-qemu' "${1}/SHA256SUMS" "${1}/manifest.json"; then
    printf 'a build without the qemu profile records the runner: %s\n' "$1" >&2
    exit 1
  fi
}

# check_kernel_runner DIR TARGET MEMORY VCPUS CMDLINE: the runner boots the
# kernel and the initramfs of the output with plain QEMU, and nothing else.
check_kernel_runner() {
  local output="$1" target="$2" memory="$3" vcpus="$4" cmdline="$5" runner args label value
  runner="${output}/run-qemu.sh"
  label="runner-${target}"
  args="${tmp}/${label}.args"
  for value in "target='${target}'" "mode='kernel'" "memory='${memory}'" "vcpus='${vcpus}'" "kernel='vmlinuz'" \
    "initrd='initrd.cpio.gz'" "disk=''" "firmware=''"; do
    grep -qx -F -- "$value" "$runner"
  done
  check_runner "$output" "$target" '' vmlinuz

  FAKE_QEMU_ARGS="$args" run_runner "${label}-boot" bash "$runner"
  [[ "$runner_status" == 0 ]]
  [[ "$(<"${tmp}/${label}-boot.out")" == "Booting ${target} under QEMU, outside a TEE: nothing is measured" ]]
  grep -qx -F -- "${target}: booting vmlinuz and initrd.cpio.gz (${memory} MiB, ${vcpus} vCPU, ${runner_accelerator})" "${tmp}/${label}-boot.err"
  # One argument on each line: the command line of the build is one of them.
  printf '%s\n' -machine q35 -accel "$runner_accel" -cpu max -m "$memory" -smp "$vcpus" \
    -kernel "${output}/vmlinuz" -initrd "${output}/initrd.cpio.gz" -append "$cmdline" \
    -net none -nographic -monitor none -serial stdio -no-reboot > "${args}.expected"
  cmp -s "$args" "${args}.expected" || { diff "${args}.expected" "$args" >&2; exit 1; }
  if grep -q -e 'sev-snp-guest' -e 'tdx-guest' -e 'nitro' -e 'confidential-guest-support' -e 'memory-encryption' -e '-object' \
    -e 'firmware.fd' -e '-bios' -e 'pflash' -e '-drive' "$args"; then
    printf 'run-qemu.sh of %s asks QEMU for a confidential guest or boots the firmware\n' "$target" >&2
    exit 1
  fi
  ok "${target} run-qemu.sh: boots the kernel and the initramfs with the command line of the build, with ${runner_accel} and no confidential guest"

  FAKE_QEMU_ARGS="$args" run_runner "${label}-options" bash "$runner" \
    --memory 4096 --timeout 30 --qemu "${qemu_bin}/qemu-system-x86_64" -- -d guest_errors
  [[ "$runner_status" == 0 ]]
  [[ "$(tr '\n' ' ' < "$args")" == *" -m 4096 -smp ${vcpus} "*" -serial stdio -no-reboot -d guest_errors " ]]
  FAKE_QEMU_ARGS="$args" FAKE_QEMU_SLEEP=60 run_runner "${label}-timeout" bash "$runner" --timeout 1
  [[ "$runner_status" == 1 ]]
  grep -q -F -- 'the guest did not power off within 1 seconds' "${tmp}/${label}-timeout.err"
  FAKE_QEMU_VERSION=2.8.1 run_runner "${label}-old-qemu" bash "$runner"
  [[ "$runner_status" == 1 ]]
  grep -q -F -- 'is QEMU 2.8: the boot needs 2.9 or later' "${tmp}/${label}-old-qemu.err"
  # The QEMU of the base image of the builders is new enough.
  FAKE_QEMU_ARGS="$args" FAKE_QEMU_VERSION=8.2.2 run_runner "${label}-qemu-8" bash "$runner"
  [[ "$runner_status" == 0 ]]
  ok "${target} run-qemu.sh: --memory, --qemu and the arguments after --; exit status 1 after the timeout and for a QEMU that is too old"

  # bash, QEMU and the tools of every system are enough; the check against
  # SHA256SUMS needs sha256sum and is left out, with a message, without it.
  FAKE_QEMU_ARGS="$args" run_runner "${label}-bare" env PATH="${qemu_bin}:${runner_tools}" bash "$runner"
  [[ "$runner_status" == 0 ]]
  grep -q -F -- 'sha256sum is not installed: the files are not checked against SHA256SUMS' "${tmp}/${label}-bare.err"
  cmp -s "$args" "${args}.expected"
  ok "${target} run-qemu.sh: needs bash and QEMU only, and says when it cannot check the files"
}

sev_profile_artifacts="${sev_artifacts},run-qemu.sh"
sev_cmdline="console=ttyS0 rdinit=/init note='two words' a&b"
run_sev_qemu() {
  local output="$1"
  shift
  run_guest sev-snp "$output" dir "${fixtures}/payload/hello" "$sev_profile_artifacts" LAUNCH_DIGEST \
    FIRMWARE="$tdvf" GUEST_MODULES_DIR="$guest_modules" SEV_VCPUS=2 KERNEL_CMDLINE="$sev_cmdline" "$@"
}
run_sev_qemu "${tmp}/output/sev-qemu" PROFILES=qemu > "${tmp}/sev-qemu.log"
check_output "${tmp}/output/sev-qemu" sev-snp "$sev_profile_artifacts" LAUNCH_DIGEST
run_sev_qemu "${tmp}/output/sev-plain" > "${tmp}/sev-plain.log"
check_output "${tmp}/output/sev-plain" sev-snp "$sev_artifacts" LAUNCH_DIGEST
no_runner "${tmp}/output/sev-plain"
same_files "${tmp}/output/sev-qemu" "${tmp}/output/sev-plain" vmlinuz initrd.cpio.gz cmdline.txt firmware.fd launch.json measurements.json
[[ "$(measurement "${tmp}/output/sev-qemu/measurements.json" LAUNCH_DIGEST status)" == computed ]]
ok "sev: run-qemu.sh with the qemu profile and not without it; the image, the launch files and the measurements are the same"
# A build without the profile leaves no runner of an earlier build behind.
run_sev_qemu "${tmp}/output/sev-qemu-then-plain" PROFILES=qemu > "${tmp}/sev-qemu-then-plain.log"
[[ -x "${tmp}/output/sev-qemu-then-plain/run-qemu.sh" ]]
run_sev_qemu "${tmp}/output/sev-qemu-then-plain" > "${tmp}/sev-qemu-then-plain.log"
no_runner "${tmp}/output/sev-qemu-then-plain"
ok "sev: a build without the qemu profile removes the runner of an earlier build"
check_kernel_runner "${tmp}/output/sev-qemu" sev-snp 1024 2 "$sev_cmdline"
expect_failure sev-unknown-profile 'the sev-snp target has the profile qemu, got: imx95' \
  run_sev_qemu "${tmp}/output/sev-bad-profile" PROFILES=imx95
expect_failure sev-runner-not-declared 'the qemu profile needs the run-qemu.sh artifact' \
  run_sev_image "${tmp}/output/sev-bad-profile" dir "${fixtures}/payload/hello" PROFILES=qemu
expect_failure sev-runner-file-not-declared 'the qemu profile needs the initrd.cpio.gz artifact' \
  run_guest sev-snp "${tmp}/output/sev-bad-profile" dir "${fixtures}/payload/hello" vmlinuz,cmdline.txt,run-qemu.sh LAUNCH_DIGEST \
  FIRMWARE="$tdvf" PROFILES=qemu
[[ ! -e "${tmp}/output/sev-bad-profile/manifest.json" && ! -e "${tmp}/output/sev-bad-profile/SHA256SUMS" ]]
ok "sev: a refused profile leaves no manifest"

tdx_profile_artifacts="${tdx_artifacts},run-qemu.sh"
run_tdx_qemu() {
  local output="$1"
  shift
  run_guest tdx "$output" dir "${fixtures}/payload/hello" "$tdx_profile_artifacts" "$tdx_measurements" \
    FIRMWARE="$tdvf" GUEST_MODULES_DIR="$guest_modules" TDX_VCPUS=4 TDX_MIN_MEMORY_MIB=4096 "$@"
}
run_tdx_qemu "${tmp}/output/tdx-qemu" PROFILES=qemu > "${tmp}/tdx-qemu.log"
check_output "${tmp}/output/tdx-qemu" tdx "$tdx_profile_artifacts" "$tdx_measurements"
run_tdx_qemu "${tmp}/output/tdx-plain" > "${tmp}/tdx-plain.log"
check_output "${tmp}/output/tdx-plain" tdx "$tdx_artifacts" "$tdx_measurements"
no_runner "${tmp}/output/tdx-plain"
same_files "${tmp}/output/tdx-qemu" "${tmp}/output/tdx-plain" vmlinuz initrd.cpio.gz cmdline.txt firmware.fd launch.json measurements.json
[[ "$(measurement "${tmp}/output/tdx-qemu/measurements.json" MRTD status)" == computed ]]
ok "tdx: run-qemu.sh with the qemu profile and not without it; the image, the launch files and the measurements are the same"
# The memory and the vCPUs of the runner are those of the launch parameters.
check_kernel_runner "${tmp}/output/tdx-qemu" tdx 4096 4 'console=ttyS0 rdinit=/init'
expect_failure tdx-unknown-profile 'the tdx target has the profile qemu, got: qemu,imx95' \
  run_tdx_qemu "${tmp}/output/tdx-bad-profile" PROFILES=qemu,imx95
[[ ! -e "${tmp}/output/tdx-bad-profile/manifest.json" ]]

# --- cvm --------------------------------------------------------------------

python3 - "$images_dir" <<'PYEOF'
import json
import pathlib
import re
import sys

directory = pathlib.Path(sys.argv[1]) / "extensions/cvm"
profiles = json.loads((directory / "profiles.json").read_text())
target = (directory / "target.pkrvars.hcl").read_text()
declared_profiles = re.search(r'^profiles\s*=\s*"([^"]*)"', target, re.M).group(1).split(",")
assert declared_profiles == list(profiles), (declared_profiles, list(profiles))
assert not re.search(r"^profile_selection\s*=", target, re.M), "every profile is built unless a build selects some"
# The qemu profile is no service: it adds the runner, and has no measurements
# and nothing that describes a service.
assert profiles["qemu"] == {"service": False, "artifact": "run-qemu.sh"}, profiles["qemu"]
services = {name: profile for name, profile in profiles.items() if profile.get("service", True)}
assert list(services) == ["aws-ec2", "aws-snp", "gcp-tdx", "gcp-snp", "azure-snp", "azure-tdx"], list(services)
declared = re.findall(r'"([^"]+)"', re.search(r"^measurements\s*=\s*\[(.*?)\]", target, re.M | re.S).group(1))
expected = [f"{name}.{register}" for name, profile in services.items() for register in profile["measurements"]]
assert declared == expected, (declared, expected)
artifacts = re.findall(r'"([^"]+)"', re.search(r"^artifacts\s*=\s*\[(.*?)\]", target, re.M).group(1))
for name, profile in profiles.items():
    assert profile["artifact"] in artifacts, f"{name}: {profile['artifact']} is not an artifact of the target"
for name, profile in services.items():
    assert profile["imageLink"] in ("measured", "via-vtpm", "none"), name
    assert profile["evidence"] and profile["dependsOn"] and profile["register"] and profile["instance"]["requires"], name
# A service whose evidence covers the firmware of its provider only claims no image link.
assert {name for name, profile in services.items() if profile["imageLink"] == "none"} == {"aws-snp", "gcp-snp", "gcp-tdx"}
PYEOF
ok "cvm: the target declares the profiles, artifacts and measurements of its services, and the qemu profile as no service"

# The disk tools and ukify are stand-ins here: the stand-in disk holds the
# image at its start. The real layout is checked where the real tools are.
cvm_profiles=aws-ec2,aws-snp,gcp-tdx,gcp-snp,azure-snp,azure-tdx,qemu
cvm_artifacts=disk.raw,disk.vhd,disk.raw.tar.gz,guest.efi,vmlinuz,initrd.cpio.gz,cmdline.txt,firmware.fd,launch.json,services.json,run-qemu.sh
cvm_measurements=aws-ec2.PCR4,aws-ec2.PCR12,aws-snp.MEASUREMENT,gcp-tdx.MRTD,gcp-tdx.RTMR1,gcp-tdx.RTMR2,gcp-snp.MEASUREMENT,azure-snp.PCR11,azure-snp.PARAVISOR,azure-tdx.PCR11,azure-tdx.PARAVISOR
for module in nvme-core nvme hv_vmbus hv_storvsc; do
  printf 'fixture module %s\n' "$module" > "${guest_modules}/kernel/drivers/${module}.ko"
done
run_cvm() {
  local output="$1"
  shift
  run_guest cvm "$output" dir "${fixtures}/payload/hello" "$cvm_artifacts" "$cvm_measurements" \
    PATH="${fixtures}/cvm/bin:${fixtures}/bin:$PATH" PROFILES="$cvm_profiles" FIRMWARE="$tdvf" SYSTEMD_MEASURE="${tmp}/no-systemd-measure" \
    GUEST_MODULES_DIR="$guest_modules" \
    GUEST_MODULES=tsm,sev-guest,tdx-guest,nvme-core,nvme,hv_vmbus,hv_storvsc "$@"
}

run_cvm "${tmp}/output/cvm" > "${tmp}/cvm.log"
check_output "${tmp}/output/cvm" cvm "$cvm_artifacts" "$cvm_measurements"
python3 - "${tmp}/output/cvm" "$images_dir" "$tdvf" <<'PYEOF'
import gzip
import hashlib
import json
import pathlib
import struct
import sys
import tarfile

output, root, firmware = (pathlib.Path(argument) for argument in sys.argv[1:])
disk = (output / "disk.raw").read_bytes()
assert len(disk) == 1 << 30, len(disk)
uki = (output / "guest.efi").read_bytes()
assert uki == b"".join((output / name).read_bytes() for name in ("vmlinuz", "initrd.cpio.gz", "cmdline.txt"))
# The stand-in tools put the partition table that was asked for at the start
# of the disk and the boot file at the start of the partition, at 1 MiB.
assert disk.startswith(
    b"fixture-gpt --clear --set-alignment=2048 --disk-guid=54454553-5441-4356-4d00-000000000001 "
    b"--new=1:2048:+1022M --typecode=1:ef00 --change-name=1:ESP "
    b"--partition-guid=1:54454553-5441-4356-4d00-000000000002\n"
), disk[:200]
boot = b"fixture-file ::EFI/BOOT/BOOTX64.EFI\n" + uki
assert disk[1 << 20 : (1 << 20) + len(boot)] == boot

# disk.vhd: the disk and a footer of a fixed-size VHD whose sizes are those of the disk.
vhd = (output / "disk.vhd").read_bytes()
assert vhd[:-512] == disk
footer = vhd[-512:]
cookie, features, version, offset, stamp, creator = struct.unpack_from(">8sIIQI4s", footer)
original, current = struct.unpack_from(">QQ", footer, 40)
disk_type, checksum = struct.unpack_from(">II", footer, 60)
assert (cookie, version, offset, stamp, disk_type) == (b"conectix", 0x00010000, 0xFFFFFFFFFFFFFFFF, 0, 2), footer[:64]
assert original == current == len(disk) and current % (1 << 20) == 0
assert checksum == ~(sum(footer) - sum(footer[64:68])) & 0xFFFFFFFF
assert footer[68:84] == hashlib.sha256(disk).digest()[:16] and footer[85:] == bytes(427)

# disk.raw.tar.gz: one member, disk.raw, without the time or the owner of the build.
with tarfile.open(output / "disk.raw.tar.gz") as archive:
    members = archive.getmembers()
    assert [member.name for member in members] == ["disk.raw"], members
    member = members[0]
    assert (member.mtime, member.uid, member.gid, member.mode, member.size) == (0, 0, 0, 0o644, len(disk)), member
    assert archive.extractfile(member).read() == disk
assert (output / "disk.raw.tar.gz").read_bytes()[4:8] == bytes(4), "the gzip header carries a time"
with gzip.open(output / "disk.raw.tar.gz") as stream:
    assert stream.read(512)[257:265] == b"ustar  \0", "the archive is not in the old GNU format"

profiles = json.loads((root / "extensions/cvm/profiles.json").read_text())
services = json.loads((output / "services.json").read_text())
assert services["version"] == 1 and services["disk"] == "disk.raw" and services["uki"] == "guest.efi"
# Every service has an entry, and the qemu profile, which is no service, has none.
assert list(services["services"]) == sorted(name for name in profiles if name != "qemu"), list(services["services"])
assert len(services["services"]) == 6 and "qemu" not in json.dumps(services), services
measurements = json.loads((output / "measurements.json").read_text())["measurements"]
names = []
for name, service in services["services"].items():
    assert service["measurements"] == [f"{name}.{register}" for register in profiles[name]["measurements"]], service
    for key in ("evidence", "imageLink", "dependsOn", "artifact", "format", "register", "instance"):
        assert service[key] == profiles[name][key], (name, key)
    assert (output / service["artifact"]).is_file()
    names += service["measurements"]
assert sorted(names) == sorted(measurements), (names, sorted(measurements))
# Nothing is claimed for what the firmware of a provider defines, and nothing
# is computed without the tool that defines the value.
for name in ("aws-snp.MEASUREMENT", "gcp-snp.MEASUREMENT", "gcp-tdx.MRTD", "gcp-tdx.RTMR1", "gcp-tdx.RTMR2"):
    assert measurements[name]["status"] == "not-computed" and ("firmware" in measurements[name]["reason"]), measurements[name]
for name in ("aws-ec2.PCR4", "aws-ec2.PCR12"):
    assert measurements[name]["status"] == "not-computed" and "nitro-tpm-pcr-compute is not installed" in measurements[name]["reason"]
for name in ("azure-snp.PCR11", "azure-tdx.PCR11"):
    assert measurements[name]["status"] == "not-computed" and "systemd-measure" in measurements[name]["reason"]
# The virtual TPM of Azure is run by the paravisor, whose measurement no build can state.
for name in ("azure-snp.PARAVISOR", "azure-tdx.PARAVISOR"):
    assert measurements[name]["status"] == "not-computed" and "paravisor of Microsoft" in measurements[name]["reason"]

assert json.loads((output / "launch.json").read_text()) == {
    "boot": "disk", "disk": "disk.raw", "firmware": "firmware.fd", "vcpus": 1, "version": 1,
}
assert (output / "firmware.fd").read_bytes() == firmware.read_bytes()
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert {"disk.raw", "disk.vhd", "disk.raw.tar.gz", "services.json", "launch.json", "firmware.fd", "run-qemu.sh"} <= summed, summed
PYEOF
gzip -dc "${tmp}/output/cvm/initrd.cpio.gz" | (mkdir -p "${tmp}/cvm-initrd" && cd "${tmp}/cvm-initrd" && cpio -i -d --quiet init lib/modules/teesta/modules.list)
[[ "$(tr '\n' ' ' < "${tmp}/cvm-initrd/lib/modules/teesta/modules.list")" == 'tsm.ko sev-guest.ko tdx-guest.ko nvme-core.ko nvme.ko hv_vmbus.ko hv_storvsc.ko ' ]]
grep -qx '/payload/run' "${tmp}/cvm-initrd/init"
if grep -q -e 'teesta/teesta' -e 'attest' "${tmp}/cvm-initrd/init"; then
  printf '/init of the disk image runs something that is not the payload\n' >&2
  exit 1
fi
ok "cvm: one disk, a fixed VHD and an oldgnu tar of it, services.json and the measurements of every service"

run_cvm "${tmp}/output/cvm-again" > "${tmp}/cvm-again.log"
for file in disk.raw disk.vhd disk.raw.tar.gz guest.efi services.json measurements.json; do
  cmp -s "${tmp}/output/cvm/${file}" "${tmp}/output/cvm-again/${file}" || { printf '%s differs between two builds\n' "$file" >&2; exit 1; }
done
ok "cvm: the same inputs give the same disk and the same formats, byte for byte"

# One service: only its disk format, its profile and its measurements, by
# the tool that defines them.
run_cvm "${tmp}/output/cvm-aws" PROFILES=aws-ec2 PATH="${fixtures}/cvm/tools:${fixtures}/cvm/bin:${fixtures}/bin:$PATH" > "${tmp}/cvm-aws.log"
check_output "${tmp}/output/cvm-aws" cvm disk.raw,guest.efi,vmlinuz,initrd.cpio.gz,cmdline.txt,firmware.fd,launch.json,services.json aws-ec2.PCR4,aws-ec2.PCR12
[[ ! -e "${tmp}/output/cvm-aws/disk.vhd" && ! -e "${tmp}/output/cvm-aws/disk.raw.tar.gz" ]]
# A build that names services has no runner: the qemu profile is not among them.
no_runner "${tmp}/output/cvm-aws"
cmp -s "${tmp}/output/cvm/disk.raw" "${tmp}/output/cvm-aws/disk.raw"
python3 - "${tmp}/output/cvm-aws" <<'PYEOF'
import hashlib
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
assert list(json.loads((output / "services.json").read_text())["services"]) == ["aws-ec2"]
measurements = json.loads((output / "measurements.json").read_text())["measurements"]
assert sorted(measurements) == ["aws-ec2.PCR12", "aws-ec2.PCR4"], sorted(measurements)
pcr4 = measurements["aws-ec2.PCR4"]
assert pcr4["status"] == "computed" and pcr4["algorithm"] == "sha384" and "nitro-tpm-pcr-compute fixture" in pcr4["method"], pcr4
assert pcr4["value"] == hashlib.sha384((output / "guest.efi").read_bytes()).hexdigest(), pcr4
assert measurements["aws-ec2.PCR12"]["value"] == "0" * 96
manifest = json.loads((output / "manifest.json").read_text())
assert manifest["tools"]["nitro-tpm-pcr-compute"] == "nitro-tpm-pcr-compute fixture", manifest["tools"]
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert not {"disk.vhd", "disk.raw.tar.gz"} & summed, summed
PYEOF
ok "cvm: a build for one service has its format, profile and measurements only"

run_cvm "${tmp}/output/cvm-tool-fails" PROFILES=aws-ec2 FIXTURE_PCR_COMPUTE_FAILS=1 \
  PATH="${fixtures}/cvm/tools:${fixtures}/cvm/bin:${fixtures}/bin:$PATH" > "${tmp}/cvm-tool-fails.log"
[[ "$(measurement "${tmp}/output/cvm-tool-fails/measurements.json" aws-ec2.PCR4 status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/cvm-tool-fails/measurements.json" aws-ec2.PCR4 reason)" == *'nitro-tpm-pcr-compute failed: fixture failure'* ]]
ok "cvm: a failing measurement tool gives not-computed with its message, not a value"

# With the real disk tools on this machine, the real layout is checked: a GPT
# disk whose EFI system partition holds the image as the boot file.
if command -v sgdisk >/dev/null 2>&1 && command -v mkfs.vfat >/dev/null 2>&1 &&
  command -v mmd >/dev/null 2>&1 && command -v mcopy >/dev/null 2>&1; then
  mkdir -p "${tmp}/cvm-ukify"
  cp "${fixtures}/cvm/bin/ukify" "${tmp}/cvm-ukify/ukify"
  run_cvm "${tmp}/output/cvm-real-disk" PROFILES=aws-ec2 PATH="${tmp}/cvm-ukify:${fixtures}/bin:$PATH" > "${tmp}/cvm-real-disk.log"
  python3 "${images_dir}/tests/check-disk.py" "${tmp}/output/cvm-real-disk/disk.raw" "${tmp}/output/cvm-real-disk/guest.efi" > /dev/null
  run_cvm "${tmp}/output/cvm-real-disk-again" PROFILES=aws-ec2 PATH="${tmp}/cvm-ukify:${fixtures}/bin:$PATH" > "${tmp}/cvm-real-disk-again.log"
  cmp -s "${tmp}/output/cvm-real-disk/disk.raw" "${tmp}/output/cvm-real-disk-again/disk.raw"
  ok "cvm: sgdisk, mkfs.vfat and mtools write a reproducible GPT disk with EFI/BOOT/BOOTX64.EFI"
else
  printf '# cvm: the disk layout was not checked here: sgdisk, mkfs.vfat and mtools are not all installed\n'
fi

expect_failure cvm-unknown-profile "unknown profile 'nope'" run_cvm "${tmp}/output/cvm-bad" PROFILES=aws-ec2,nope
expect_failure cvm-no-service 'no profile is selected; set profiles to at least one service' run_cvm "${tmp}/output/cvm-bad" PROFILES=
expect_failure cvm-bad-disk-size 'disk_size_mib must be a multiple of 1024' run_cvm "${tmp}/output/cvm-bad" DISK_SIZE_MIB=100
[[ ! -e "${tmp}/output/cvm-bad/manifest.json" && ! -e "${tmp}/output/cvm-bad/SHA256SUMS" ]]
ok "cvm: refused builds leave no manifest"

# The qemu profile is no service: it adds run-qemu.sh, which boots the disk
# through the firmware of the output under QEMU outside a TEE.
cvm_service_artifacts="${cvm_artifacts%,run-qemu.sh}"
run_cvm "${tmp}/output/cvm-services" PROFILES="${cvm_profiles%,qemu}" > "${tmp}/cvm-services.log"
check_output "${tmp}/output/cvm-services" cvm "$cvm_service_artifacts" "$cvm_measurements"
no_runner "${tmp}/output/cvm-services"
# shellcheck disable=SC2086 # the names of the artifacts are words
same_files "${tmp}/output/cvm" "${tmp}/output/cvm-services" ${cvm_service_artifacts//,/ } measurements.json
ok "cvm: run-qemu.sh with every profile and not with the services alone; the disk, its formats, services.json and the measurements are the same"

cvm_qemu_artifacts=disk.raw,guest.efi,vmlinuz,initrd.cpio.gz,cmdline.txt,firmware.fd,launch.json,services.json,run-qemu.sh
run_cvm "${tmp}/output/cvm-qemu" PROFILES=qemu > "${tmp}/cvm-qemu.log"
check_output "${tmp}/output/cvm-qemu" cvm "$cvm_qemu_artifacts" ''
[[ ! -e "${tmp}/output/cvm-qemu/disk.vhd" && ! -e "${tmp}/output/cvm-qemu/disk.raw.tar.gz" ]]
same_files "${tmp}/output/cvm" "${tmp}/output/cvm-qemu" disk.raw guest.efi vmlinuz initrd.cpio.gz cmdline.txt firmware.fd launch.json run-qemu.sh
python3 - "${tmp}/output/cvm-qemu" <<'PYEOF'
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
assert json.loads((output / "services.json").read_text()) == {
    "version": 1, "disk": "disk.raw", "uki": "guest.efi", "services": {},
}
assert json.loads((output / "measurements.json").read_text()) == {"target": "cvm", "measurements": {}}
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert not {"disk.vhd", "disk.raw.tar.gz"} & summed, summed
PYEOF
ok "cvm: the qemu profile alone gives the disk, the firmware and run-qemu.sh, with no service, no measurement and no other disk format"

cvm_runner="${tmp}/output/cvm/run-qemu.sh"
for value in "target='cvm'" "mode='disk'" "memory='1024'" "vcpus='1'" "disk='disk.raw'" "firmware='firmware.fd'" \
  "kernel=''" "initrd=''" "cmdline=''"; do
  grep -qx -F -- "$value" "$cvm_runner"
done
check_runner "${tmp}/output/cvm" cvm '' disk.raw

# run_cvm_runner LABEL PATH ARGUMENT...: the runner with the tools of PATH.
cvm_args="${tmp}/runner-cvm.args"
swtpm_args="${tmp}/runner-cvm.swtpm-args"
swtpm_pid="${tmp}/runner-cvm.swtpm-pid"
run_cvm_runner() {
  local label="$1" path="$2"
  shift 2
  rm -f -- "$cvm_args" "$swtpm_args" "$swtpm_pid"
  FAKE_QEMU_ARGS="$cvm_args" FAKE_SWTPM_ARGS="$swtpm_args" FAKE_SWTPM_PID="$swtpm_pid" TMPDIR="${tmp}/runner-tmp" \
    run_runner "$label" env PATH="$path" bash "$cvm_runner" "$@"
}
# no_tpm_left: the software TPM is stopped and its state is removed.
no_tpm_left() {
  [[ -z "$(ls -A "${tmp}/runner-tmp")" ]]
  if [[ -e "$swtpm_pid" ]] && kill -0 "$(<"$swtpm_pid")" 2>/dev/null; then
    printf 'the software TPM runs on after the runner ended\n' >&2
    exit 1
  fi
}
cvm_boot_args=(
  -machine q35 -accel "$runner_accel" -cpu max -m 1024 -smp 1
  -drive "if=pflash,unit=0,format=raw,readonly=on,file=${tmp}/output/cvm/firmware.fd"
  -drive "if=none,id=disk0,format=raw,readonly=on,file=${tmp}/output/cvm/disk.raw"
  -device "virtio-blk-pci,drive=disk0,bootindex=0"
)
cvm_console_args=(-net none -nographic -monitor none -serial stdio -no-reboot)

run_cvm_runner runner-cvm-tpm "${swtpm_bin}:${runner_path}"
[[ "$runner_status" == 0 ]]
[[ "$(<"${tmp}/runner-cvm-tpm.out")" == 'Booting cvm under QEMU, outside a TEE: nothing is measured' ]]
tpm_state="$(sed -n 's/^dir=//p' "$swtpm_args")"
[[ "$tpm_state" == "${tmp}/runner-tmp/run-qemu-tpm."* ]]
printf '%s\n' socket --tpm2 --terminate --tpmstate "dir=${tpm_state}" --ctrl "type=unixio,path=${tpm_state}/swtpm.sock" | cmp -s - "$swtpm_args"
printf '%s\n' "${cvm_boot_args[@]}" -chardev "socket,id=chrtpm,path=${tpm_state}/swtpm.sock" \
  -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 "${cvm_console_args[@]}" > "${cvm_args}.expected"
cmp -s "$cvm_args" "${cvm_args}.expected" || { diff "${cvm_args}.expected" "$cvm_args" >&2; exit 1; }
if grep -q -e 'sev-snp-guest' -e 'tdx-guest' -e 'nitro' -e 'confidential-guest-support' -e 'memory-encryption' -e '-object' \
  -e '-kernel' -e '-initrd' -e '-append' "$cvm_args"; then
  printf 'run-qemu.sh of cvm asks QEMU for a confidential guest or boots a kernel of its own\n' >&2
  exit 1
fi
grep -qx -F -- 'cvm: a software TPM 2.0 (swtpm) is attached: its PCRs are those of this boot under QEMU' "${tmp}/runner-cvm-tpm.err"
grep -qx -F -- "cvm: booting disk.raw through firmware.fd (1024 MiB, 1 vCPU, ${runner_accelerator})" "${tmp}/runner-cvm-tpm.err"
no_tpm_left
# Every file of the output is as the build wrote it.
(cd "${tmp}/output/cvm" && sha256sum -c SHA256SUMS >/dev/null)
ok "cvm run-qemu.sh: boots the disk through the firmware, both read-only, with ${runner_accel}, no confidential guest and a software TPM 2.0 whose state is removed afterwards"

run_cvm_runner runner-cvm-no-tpm "$runner_path"
[[ "$runner_status" == 0 ]]
grep -qx -F -- 'cvm: swtpm is not installed: booting without a TPM' "${tmp}/runner-cvm-no-tpm.err"
printf '%s\n' "${cvm_boot_args[@]}" "${cvm_console_args[@]}" > "${cvm_args}.expected"
cmp -s "$cvm_args" "${cvm_args}.expected" || { diff "${cvm_args}.expected" "$cvm_args" >&2; exit 1; }
no_tpm_left
ok "cvm run-qemu.sh: without swtpm it says that it boots without a TPM, and attaches none"

FAKE_QEMU_VERSION=2.10.0 run_cvm_runner runner-cvm-old-tpm "${swtpm_bin}:${runner_path}"
[[ "$runner_status" == 0 && ! -e "$swtpm_args" ]]
grep -q -F -- 'is QEMU 2.10, older than 2.11: booting without a TPM' "${tmp}/runner-cvm-old-tpm.err"
cmp -s "$cvm_args" "${cvm_args}.expected"
FAKE_QEMU_VERSION=2.8.1 run_cvm_runner runner-cvm-old-qemu "${swtpm_bin}:${runner_path}"
[[ "$runner_status" == 1 && ! -e "$swtpm_args" && ! -e "$cvm_args" ]]
grep -q -F -- 'is QEMU 2.8: the boot needs 2.9 or later' "${tmp}/runner-cvm-old-qemu.err"
ok "cvm run-qemu.sh: a QEMU before 2.11 boots without the software TPM; exit status 1 for a QEMU before 2.9"

run_cvm_runner runner-cvm-options "${swtpm_bin}:${runner_path}" --memory 2048 --timeout 30 --qemu "${qemu_bin}/qemu-system-x86_64" -- -d guest_errors
[[ "$runner_status" == 0 ]]
[[ "$(tr '\n' ' ' < "$cvm_args")" == *" -m 2048 -smp 1 "*" -device tpm-tis,tpmdev=tpm0 "*" -serial stdio -no-reboot -d guest_errors " ]]
no_tpm_left
FAKE_QEMU_SLEEP=60 run_cvm_runner runner-cvm-timeout "${swtpm_bin}:${runner_path}" --timeout 1
[[ "$runner_status" == 1 && -s "$swtpm_args" ]]
grep -q -F -- 'the guest did not power off within 1 seconds' "${tmp}/runner-cvm-timeout.err"
no_tpm_left
mkdir -p "${tmp}/swtpm-broken"
printf '#!/bin/sh\nexit 1\n' > "${tmp}/swtpm-broken/swtpm"
chmod +x "${tmp}/swtpm-broken/swtpm"
run_cvm_runner runner-cvm-broken-tpm "${tmp}/swtpm-broken:${runner_path}"
[[ "$runner_status" == 1 && ! -e "$cvm_args" ]]
grep -qx -F -- 'cvm: swtpm did not start' "${tmp}/runner-cvm-broken-tpm.err"
no_tpm_left
ok "cvm run-qemu.sh: --memory, --qemu and the arguments after --; exit status 1 after the timeout and for a software TPM that does not start, and no state is left"

# --- cca --------------------------------------------------------------------

cca_cache="${tmp}/cca-cache"
mkdir -p "${cca_cache}/out"
for file in flash.bin Image lkvm; do
  printf 'fixture:%s\n' "$file" > "${cca_cache}/out/${file}"
done
printf 'rmm=fixture://rmm@00a1\nedk2=fixture://edk2@00e1\ntfa=fixture://tfa@0071\n' > "${cca_cache}/out/firmware.stamp"
printf 'linux=fixture://linux@0011 config=2\n' > "${cca_cache}/out/kernel.stamp"
printf 'dtc=fixture://dtc@00d1\nkvmtool=fixture://kvmtool@0061\n' > "${cca_cache}/out/kvmtool.stamp"
cca_artifacts=flash.bin,Image,host-initrd.cpio.gz,realm-initrd.cpio.gz,realm-cmdline.txt,run-qemu.sh
# The target file selects the qemu profile, its only one, for every build.
cca_pins=(
  PROFILES=qemu
  RMM_REPO=fixture://rmm RMM_COMMIT=00a1 EDK2_REPO=fixture://edk2 EDK2_COMMIT=00e1
  TFA_REPO=fixture://tfa TFA_COMMIT=0071 LINUX_REPO=fixture://linux LINUX_COMMIT=0011
  DTC_REPO=fixture://dtc DTC_COMMIT=00d1 KVMTOOL_REPO=fixture://kvmtool KVMTOOL_COMMIT=0061
)

run_guest cca "${tmp}/output/cca" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" > "${tmp}/cca.log"
check_output "${tmp}/output/cca" cca "$cca_artifacts" RIM
grep -q 'reusing cached firmware' "${tmp}/cca.log"
initrd_list "${tmp}/output/cca/realm-initrd.cpio.gz" > "${tmp}/cca-realm.list"
grep -qx 'payload/run' "${tmp}/cca-realm.list"
grep -qx 'init' "${tmp}/cca-realm.list"
initrd_list "${tmp}/output/cca/host-initrd.cpio.gz" > "${tmp}/cca-host.list"
for file in init bin/lkvm realm/Image realm/initrd.cpio.gz realm/cmdline; do
  grep -qx "$file" "${tmp}/cca-host.list"
done
gzip -dc "${tmp}/output/cca/host-initrd.cpio.gz" |
  (mkdir -p "${tmp}/cca-host" && cd "${tmp}/cca-host" && cpio -i -d --quiet realm/initrd.cpio.gz realm/cmdline)
cmp -s "${tmp}/cca-host/realm/initrd.cpio.gz" "${tmp}/output/cca/realm-initrd.cpio.gz"
[[ "$(<"${tmp}/cca-host/realm/cmdline")" == 'console=hvc0 quiet loglevel=4' ]]
gzip -dc "${tmp}/output/cca/realm-initrd.cpio.gz" | (mkdir -p "${tmp}/cca-realm" && cd "${tmp}/cca-realm" && cpio -i --quiet init)
grep -q 'ip addr add 10.10.0.2/24 dev eth0' "${tmp}/cca-realm/init"
[[ -x "${tmp}/output/cca/run-qemu.sh" ]]
ok "cca: realm initramfs nested in the host initramfs with lkvm and the realm kernel"

expect_failure cca-no-profile 'no profile is selected; the cca target builds its profile qemu' \
  run_guest cca "${tmp}/output/cca-bad" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" PROFILES=
expect_failure cca-unknown-profile 'the cca target has the profile qemu, got: imx95' \
  run_guest cca "${tmp}/output/cca-bad" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" PROFILES=imx95

# run-qemu.sh boots the stack as it was built and attaches nothing to it.
cca_first="Booting cca under QEMU's emulation of Arm CCA: not rooted in hardware"
grep -qx 'target=cca' "${tmp}/output/cca/run-qemu.sh"
check_runner "${tmp}/output/cca" cca 'Arm CCA' flash.bin
FAKE_QEMU_ARGS="${tmp}/cca-qemu.args" CONSOLE_LOG=- run_runner cca-runner bash "${tmp}/output/cca/run-qemu.sh"
[[ "$runner_status" == 0 ]]
[[ "$(<"${tmp}/cca-runner.out")" == "$cca_first" ]]
cca_args="$(tr '\n' ' ' < "${tmp}/cca-qemu.args")"
[[ "$cca_args" == "-M virt,virtualization=on,secure=on,gic-version=3,acpi=off -cpu max,x-rme=on,sme=off,pauth-impdef=on -accel tcg,thread=multi -m 3G -smp 4 -bios ${tmp}/output/cca/flash.bin -kernel ${tmp}/output/cca/Image -initrd ${tmp}/output/cca/host-initrd.cpio.gz -append console=ttyAMA0 kvm-arm.mode=rmm rdinit=/init cca.realm_mem=512 cca.realm_cpus=1 "*" -net none -nographic -monitor none -no-reboot -serial stdio " ]]
if grep -q -e 'virtio-blk' -e 'request' -e 'sev-snp-guest' -e 'tdx-guest' -e 'nitro' "${tmp}/cca-qemu.args"; then
  printf 'run-qemu.sh attaches a disk to the CCA host or launches a guest of another TEE\n' >&2
  exit 1
fi
ok "cca: run-qemu.sh boots the firmware, the host and the realm with QEMU's RME emulation"

FAKE_QEMU_ARGS="${tmp}/cca-qemu.args" run_runner cca-runner-options bash "${tmp}/output/cca/run-qemu.sh" \
  --memory 4096 --timeout 30 --qemu "${qemu_bin}/qemu-system-aarch64" -- -d guest_errors
[[ "$runner_status" == 0 ]]
cca_args="$(tr '\n' ' ' < "${tmp}/cca-qemu.args")"
[[ "$cca_args" == *" -m 4096 -smp 4 "*" -serial file:${tmp}/output/cca/console.log -d guest_errors " ]]
rm -f -- "${tmp}/output/cca/console.log"
FAKE_QEMU_ARGS="${tmp}/cca-qemu.args" FAKE_QEMU_SLEEP=60 CONSOLE_LOG=- \
  run_runner cca-runner-timeout bash "${tmp}/output/cca/run-qemu.sh" --timeout 1
[[ "$runner_status" == 1 ]]
grep -q -F -- 'the guest did not power off within 1 seconds' "${tmp}/cca-runner-timeout.err"
FAKE_QEMU_VERSION=8.2.2 CONSOLE_LOG=- run_runner cca-runner-old-qemu bash "${tmp}/output/cca/run-qemu.sh"
[[ "$runner_status" == 1 ]]
grep -q -F -- 'is QEMU 8.2: the boot needs 9.0 or later' "${tmp}/cca-runner-old-qemu.err"
ok "cca run-qemu.sh: --memory, --qemu and the arguments after --; exit status 1 after the timeout and for a QEMU that is too old"

[[ "$(measurement "${tmp}/output/cca/measurements.json" RIM status)" == not-computed ]]
[[ -n "$(measurement "${tmp}/output/cca/measurements.json" RIM reason)" ]]
[[ "$(measurement "${tmp}/output/cca/measurements.json" realm_initrd_sha256 value)" == \
  "$(sha256sum "${tmp}/output/cca/realm-initrd.cpio.gz" | cut -d ' ' -f 1)" ]]
python3 - "${tmp}/output/cca/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

inputs = {item["name"]: item for item in json.loads(pathlib.Path(sys.argv[1]).read_text())["inputs"]}
assert inputs["rmm"]["digest"] == "git:00a1" and inputs["linux"]["digest"] == "git:0011", inputs
assert {"payload", "busybox", "rmm", "edk2", "tf-a", "linux", "dtc", "kvmtool"} <= set(inputs), inputs
PYEOF
ok "cca: RIM not-computed with a reason, component pins and realm digests recorded"

# shellcheck disable=SC2016 # expanded by the fixture script
printf '#!/usr/bin/env bash\n[[ "$1" != -C || "$3" != fetch ]] || exit 1\nexec %q "$@"\n' "$(command -v git)" > "${fake_bin}/git"
printf '#!/usr/bin/env bash\nexit 0\n' > "${fake_bin}/cmake"
chmod +x "${fake_bin}/git" "${fake_bin}/cmake"
expect_failure cca-stale-cache 'could not fetch rmm commit 00a2' \
  run_guest cca "${tmp}/output/cca-bad" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" RMM_COMMIT=00a2 PATH="${fake_bin}:${fixtures}/bin:$PATH"
rm -f -- "${fake_bin}/git" "${fake_bin}/cmake"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' > "${tmp}/x86-binary"
chmod +x "${tmp}/x86-binary"
expect_failure cca-wrong-architecture 'is not built for aarch64' \
  run_guest cca "${tmp}/output/cca-bad" binary "${tmp}/x86-binary" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}"
expect_failure cca-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest cca "${tmp}/output/cca-bad" dir "${fixtures}/payload/no-entrypoint" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}"
[[ ! -e "${tmp}/output/cca-bad/manifest.json" ]]
ok "cca: refused builds leave no manifest"

# --- optee ------------------------------------------------------------------

# The pipeline runs against stand-ins: the trees of OP-TEE OS and TF-A in
# tests/fixtures/optee as Git repositories, a cross compiler that writes the
# header of an arm64 ELF file, and the other components as cached builds.
# The keys are made here: the fixtures hold none.
if ! command -v openssl >/dev/null 2>&1; then
  printf '# optee: the pipeline was not checked here: openssl is not installed\n'
else
optee="${tmp}/optee"
optee_cache="${optee}/cache"
optee_project="${optee}/project"
optee_client="${optee_cache}/out/optee-client/usr"
mkdir -p "${optee_client}/sbin" "${optee_client}/include" "${optee_client}/lib" "${optee}/sysroot" "${optee}/keys" "${optee}/repos"
cp -R "${fixtures}/optee/project" "$optee_project"
mkdir -p "${optee_project}/keys"
openssl genrsa -out "${optee}/keys/development.pem" 2048 2>/dev/null
openssl genrsa -out "${optee_project}/keys/ta.pem" 2048 2>/dev/null
printf 'not a key\n' > "${optee_project}/keys/notes.txt"

# optee_repository NAME: the stand-in tree NAME as a repository; prints its commit.
optee_repository() {
  local repository="${optee}/repos/$1"
  cp -R "${fixtures}/optee/$1" "$repository"
  if [[ "$1" == optee_os ]]; then
    install -D -m 0644 "${optee}/keys/development.pem" "${repository}/keys/default_ta.pem"
  fi
  git -C "$repository" init -q
  git -C "$repository" config user.email smoke@example.invalid
  git -C "$repository" config user.name "Images smoke test"
  git -C "$repository" config commit.gpgsign false
  git -C "$repository" add -A -f .
  git -C "$repository" commit -qm "fixture $1"
  git -C "$repository" rev-parse HEAD
}
optee_os_commit="$(optee_repository optee_os)"
optee_tfa_commit="$(optee_repository tfa)"

printf 'fixture:tee-supplicant\n' > "${optee_client}/sbin/tee-supplicant"
chmod +x "${optee_client}/sbin/tee-supplicant"
printf 'fixture:tee_client_api.h\n' > "${optee_client}/include/tee_client_api.h"
printf 'fixture:libteec\n' > "${optee_client}/lib/libteec.so.2"
printf 'fixture:ld\n' > "${optee}/sysroot/ld-linux-aarch64.so.1"
printf 'fixture:libc\n' > "${optee}/sysroot/libc.so.6"
for file in QEMU_EFI.fd Image; do
  printf 'fixture:%s\n' "$file" > "${optee_cache}/out/${file}"
done
printf 'optee-client=fixture://optee-client@00c1 config=1\n' > "${optee_cache}/out/optee-client.stamp"
printf 'edk2=fixture://edk2@00e1 config=1\n' > "${optee_cache}/out/edk2.stamp"
printf 'linux=fixture://linux@0011 config=1\n' > "${optee_cache}/out/kernel.stamp"
optee_artifacts=flash.bin,Image,initrd.cpio.gz,cmdline.txt,run-qemu.sh
optee_measurements=flash_sha256,kernel_sha256,initrd_sha256
optee_ta_hello=5b9e0e41-2636-11e1-ad9e-0002a5d5c51b
optee_ta_second=6c0f1f52-3747-12f2-be0f-1113b6e6d62c
# The target file selects the qemu profile, its only one, for every build.
optee_pins=(
  PROFILES=qemu CACHE_DIR="$optee_cache" FAKE_SYSROOT="${optee}/sysroot"
  OPTEE_OS_REPO="${optee}/repos/optee_os" OPTEE_OS_COMMIT="$optee_os_commit"
  OPTEE_CLIENT_REPO=fixture://optee-client OPTEE_CLIENT_COMMIT=00c1
  TFA_REPO="${optee}/repos/tfa" TFA_COMMIT="$optee_tfa_commit"
  EDK2_REPO=fixture://edk2 EDK2_COMMIT=00e1 LINUX_REPO=fixture://linux LINUX_COMMIT=0011
  PATH="${fixtures}/optee/bin:${fixtures}/bin:$PATH"
)

# write_optee_config VARIANT: teesta-optee.toml of the fixture project.
write_optee_config() {
  local tas='tas = ["hello/ta", "second/ta"]' host='host = ["hello/host"]' start='start = "optee_fixture_hello"'
  local top="" env=$'[env]\nCFG_TEE_TA_LOG_LEVEL = 2' signing=$'[signing]\nkey = "optee-development"'
  case "$1" in
    development) ;;
    caller) signing=$'[signing]\nprivate_key = "keys/ta.pem"' ;;
    no-tas) tas="" ;;
    empty-tas) tas='tas = []' ;;
    outside) tas='tas = ["../elsewhere/ta"]' ;;
    absolute) host='host = ["/etc"]' ;;
    no-makefile) tas='tas = ["hello/ta/include"]' ;;
    no-signing) signing="" ;;
    both-keys) signing=$'[signing]\nkey = "optee-development"\nprivate_key = "keys/ta.pem"' ;;
    key-in-ta) signing=$'[signing]\nprivate_key = "hello/ta/ta.pem"' ;;
    key-in-host) signing=$'[signing]\nprivate_key = "hello/host/keys/ta.pem"' ;;
    key-outside) signing=$'[signing]\nprivate_key = "../ta.pem"' ;;
    not-a-key) signing=$'[signing]\nprivate_key = "keys/notes.txt"' ;;
    unknown-key) top='variant = "release"' ;;
    unknown-signing-key) signing=$'[signing]\nkey = "optee-development"\nkey_id = 1' ;;
    unknown-key-value) signing=$'[signing]\nkey = "none"' ;;
    no-start) start="" ;;
    unknown-start) start='start = "no_such_program"' ;;
    reserved-variable) env=$'[env]\nTA_SIGN_KEY = "keys/other.pem"' ;;
    *) printf 'unknown optee config variant: %s\n' "$1" >&2; exit 1 ;;
  esac
  printf '%s\n' "$tas" "$host" "$start" "$top" "" "$env" "" "$signing" > "${optee_project}/teesta-optee.toml"
}

# run_optee VARIANT OUTPUT [NAME=VALUE...]: a build of the fixture project.
run_optee() {
  local variant="$1" output="$2"
  shift 2
  write_optee_config "$variant"
  run_guest optee "$output" dir "$optee_project" "$optee_artifacts" "$optee_measurements" "${optee_pins[@]}" "$@"
}

# optee_key_digest KEY: the SHA-256 of the public half as DER, as the manifest records it.
optee_key_digest() {
  openssl rsa -in "$1" -pubout -outform DER 2>/dev/null | sha256sum | cut -d ' ' -f 1
}

# optee_no_private_key OUTPUT: the key of the caller is in no file of the
# output, the initramfs or the cache.
optee_no_private_key() {
  local output="$1" line
  line="$(sed -n 3p "${optee_project}/keys/ta.pem")"
  [[ ${#line} -ge 60 ]]
  rm -rf -- "${optee}/initrd"
  mkdir -p "${optee}/initrd"
  gzip -dc "${output}/initrd.cpio.gz" | (cd "${optee}/initrd" && cpio -i -d --quiet)
  if grep -r -q -F -e "$line" -e 'PRIVATE KEY' "$output" "${optee}/initrd"; then
    printf 'the output or the initramfs of %s holds a private key\n' "$output" >&2
    exit 1
  fi
  if grep -r -q -F -e "$line" "$optee_cache"; then
    printf 'the cache holds the private key of the caller\n' >&2
    exit 1
  fi
  if find "$output" "${optee}/initrd" "$optee_cache" -name 'ta.pem' | grep -q .; then
    printf 'the key file of the caller was copied\n' >&2
    exit 1
  fi
}

run_optee development "${tmp}/output/optee" > "${tmp}/optee.log" 2>&1
check_output "${tmp}/output/optee" optee "$optee_artifacts" "$optee_measurements"
grep -q -F "WARNING: the trusted applications are signed with OP-TEE's development key, which is public" "${tmp}/optee.log"
grep -q 'building OP-TEE OS' "${tmp}/optee.log"
grep -q 'building TF-A' "${tmp}/optee.log"
for component in optee-client edk2 kernel; do
  grep -q "reusing cached ${component}" "${tmp}/optee.log"
done
grep -q -F 'fixture OP-TEE OS vexpress-qemu_armv8a ta_arm64 gicv3=y' "${tmp}/output/optee/flash.bin"
grep -q -F 'fixture BL1 qemu opteed QEMU_GICV3' "${tmp}/output/optee/flash.bin"
grep -q -F 'fixture:QEMU_EFI.fd' "${tmp}/output/optee/flash.bin"
ok "optee: OP-TEE OS and TF-A built from their pinned trees, the cached components reused"

for uuid in "$optee_ta_hello" "$optee_ta_second"; do
  [[ -f "${tmp}/output/optee/${uuid}.ta" ]]
  grep -q "  ${uuid}.ta\$" "${tmp}/output/optee/SHA256SUMS"
  [[ "$(measurement "${tmp}/output/optee/measurements.json" "ta_${uuid}_sha256" value)" == \
    "$(sha256sum "${tmp}/output/optee/${uuid}.ta" | cut -d ' ' -f 1)" ]]
  grep -q -F "signed by $(openssl pkey -in "${optee}/keys/development.pem" -pubout | sha256sum | cut -d ' ' -f 1)" "${tmp}/output/optee/${uuid}.ta"
  # The build variables of the project reach the make of the application.
  grep -q -F 'log level 2,' "${tmp}/output/optee/${uuid}.ta"
done
[[ "$(find "${tmp}/output/optee" -name '*.ta' | wc -l)" == 2 ]]
for name in flash_sha256:flash.bin kernel_sha256:Image initrd_sha256:initrd.cpio.gz cmdline_sha256:cmdline.txt; do
  [[ "$(measurement "${tmp}/output/optee/measurements.json" "${name%%:*}" value)" == \
    "$(sha256sum "${tmp}/output/optee/${name#*:}" | cut -d ' ' -f 1)" ]]
done
ok "optee: one signed .ta for each trusted application in SHA256SUMS, and the digests of the firmware, the kernel, the initramfs and each .ta as measurements"

python3 - "${tmp}/output/optee/manifest.json" "$optee_os_commit" "$optee_tfa_commit" "$(optee_key_digest "${optee}/keys/development.pem")" \
  "$optee_ta_hello" "$optee_ta_second" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
os_commit, tfa_commit, key_digest, hello, second = sys.argv[2:]
inputs = {item["name"]: item for item in manifest["inputs"]}
assert {"payload", "busybox", "optee-os", "optee-client", "tf-a", "edk2", "linux", "ta-signing-public-key"} <= set(inputs), inputs
assert inputs["optee-os"]["digest"] == f"git:{os_commit}" and inputs["tf-a"]["digest"] == f"git:{tfa_commit}", inputs
assert inputs["optee-client"]["digest"] == "git:00c1" and inputs["linux"]["digest"] == "git:0011", inputs
assert inputs["ta-signing-public-key"]["digest"] == f"sha256:{key_digest}", inputs["ta-signing-public-key"]
assert "development key" in inputs["ta-signing-public-key"]["reference"], inputs["ta-signing-public-key"]
section = manifest["optee"]
assert section["signing_key"] == "optee-development" and "public" in section["signing_key_note"], section
assert section["config"] == "teesta-optee.toml" and section["start"] == "optee_fixture_hello", section
assert section["trusted_applications"] == [
    {"uuid": hello, "path": "hello/ta", "file": f"{hello}.ta"},
    {"uuid": second, "path": "second/ta", "file": f"{second}.ta"},
], section
assert section["host"] == ["hello/host"], section
PYEOF
ok "optee: the manifest records the component pins, the public key of the trusted applications, the development key as the signer and the UUIDs"

initrd_list "${tmp}/output/optee/initrd.cpio.gz" > "${tmp}/optee-initrd.list"
for file in init usr/sbin/tee-supplicant usr/bin/optee_fixture_hello "lib/optee_armtz/${optee_ta_hello}.ta" \
  "lib/optee_armtz/${optee_ta_second}.ta" lib/libteec.so.2 lib/libc.so.6 lib/ld-linux-aarch64.so.1 bin/busybox; do
  grep -qx "$file" "${tmp}/optee-initrd.list"
done
optee_no_private_key "${tmp}/output/optee"
cmp -s "${optee}/initrd/lib/optee_armtz/${optee_ta_hello}.ta" "${tmp}/output/optee/${optee_ta_hello}.ta"
[[ "$(grep -n -m 1 -F 'tee-supplicant -d' "${optee}/initrd/init" | cut -d : -f 1)" -lt \
  "$(grep -n -x -F 'optee_fixture_hello' "${optee}/initrd/init" | cut -d : -f 1)" ]]
[[ "$(tail -n 1 "${optee}/initrd/init")" == '/bin/busybox poweroff -f' ]]
[[ "$(<"${tmp}/output/optee/cmdline.txt")" == 'console=ttyAMA0 loglevel=4 rdinit=/init' ]]
ok "optee: the initramfs holds tee-supplicant, the program with its libraries and the trusted applications; /init starts tee-supplicant, runs the start command and powers off"

run_optee caller "${tmp}/output/optee-caller" > "${tmp}/optee-caller.log" 2>&1
check_output "${tmp}/output/optee-caller" optee "$optee_artifacts" "$optee_measurements"
grep -q 'building OP-TEE OS' "${tmp}/optee-caller.log"
grep -q 'building TF-A' "${tmp}/optee-caller.log"
if grep -q 'WARNING' "${tmp}/optee-caller.log"; then
  printf 'a build with a key of the caller warns about the development key\n' >&2
  exit 1
fi
# OP-TEE OS is given the public half and nothing else; the applications are
# signed with the key where it lies.
grep -q -F 'BEGIN PUBLIC KEY' "${optee_cache}/src/optee_os-build/core/ta_pub_key.pem"
cmp -s "${optee_cache}/src/optee_os-build/core/ta_pub_key.pem" <(openssl rsa -in "${optee_project}/keys/ta.pem" -pubout 2>/dev/null)
grep -q -F "signed by $(openssl pkey -in "${optee_project}/keys/ta.pem" -pubout | sha256sum | cut -d ' ' -f 1)" \
  "${tmp}/output/optee-caller/${optee_ta_hello}.ta"
optee_no_private_key "${tmp}/output/optee-caller"
if cmp -s "${tmp}/output/optee/flash.bin" "${tmp}/output/optee-caller/flash.bin"; then
  printf 'the firmware does not change with the key of the trusted applications\n' >&2
  exit 1
fi
python3 - "${tmp}/output/optee-caller/manifest.json" "$(optee_key_digest "${optee_project}/keys/ta.pem")" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
key = next(item for item in manifest["inputs"] if item["name"] == "ta-signing-public-key")
assert key["digest"] == f"sha256:{sys.argv[2]}" and key["reference"] == "public half of keys/ta.pem", key
assert manifest["optee"]["signing_key"] == "caller" and "signing_key_note" not in manifest["optee"], manifest["optee"]
PYEOF
ok "optee: a key of the caller signs the applications, OP-TEE OS is rebuilt with its public half, and the private key is in no output, initramfs or cache"

run_optee caller "${tmp}/output/optee-caller" > "${tmp}/optee-caller-again.log" 2>&1
grep -q 'reusing cached optee-os' "${tmp}/optee-caller-again.log"
grep -q 'reusing cached firmware' "${tmp}/optee-caller-again.log"
check_output "${tmp}/output/optee-caller" optee "$optee_artifacts" "$optee_measurements"
ok "optee: a second build with the same key reuses OP-TEE OS and the firmware"

expect_failure optee-no-tas 'teesta-optee.toml names no trusted application' run_optee no-tas "${tmp}/output/optee-bad"
expect_failure optee-empty-tas 'teesta-optee.toml names no trusted application' run_optee empty-tas "${tmp}/output/optee-bad"
expect_failure optee-path-outside-the-payload 'must be a path in the payload, got: ../elsewhere/ta' run_optee outside "${tmp}/output/optee-bad"
expect_failure optee-absolute-path 'must be a path in the payload, got: /etc' run_optee absolute "${tmp}/output/optee-bad"
expect_failure optee-directory-without-makefile 'hello/ta/include has no Makefile' run_optee no-makefile "${tmp}/output/optee-bad"
expect_failure optee-no-signing-choice 'signing in teesta-optee.toml is missing' run_optee no-signing "${tmp}/output/optee-bad"
expect_failure optee-both-signing-choices 'names both key and private_key' run_optee both-keys "${tmp}/output/optee-bad"
expect_failure optee-key-in-a-trusted-application 'private_key hello/ta/ta.pem lies in the trusted application (hello/ta), which is copied into the build tree' \
  run_optee key-in-ta "${tmp}/output/optee-bad"
expect_failure optee-key-in-a-program 'private_key hello/host/keys/ta.pem lies in the normal-world program (hello/host), which is copied into the build tree' \
  run_optee key-in-host "${tmp}/output/optee-bad"
expect_failure optee-key-outside-the-payload 'must be a path in the payload, got: ../ta.pem' run_optee key-outside "${tmp}/output/optee-bad"
expect_failure optee-key-file-is-no-key 'keys/notes.txt is not a PEM RSA private key' run_optee not-a-key "${tmp}/output/optee-bad"
expect_failure optee-unknown-key 'teesta-optee.toml has unknown keys: variant' run_optee unknown-key "${tmp}/output/optee-bad"
expect_failure optee-unknown-signing-key 'has unknown keys: key_id' run_optee unknown-signing-key "${tmp}/output/optee-bad"
expect_failure optee-unknown-key-value 'key must be optee-development, got: none' run_optee unknown-key-value "${tmp}/output/optee-bad"
expect_failure optee-no-start 'teesta-optee.toml names no start command' run_optee no-start "${tmp}/output/optee-bad"
expect_failure optee-unknown-start 'runs no_such_program, which is not a program of the image' run_optee unknown-start "${tmp}/output/optee-bad"
expect_failure optee-reserved-variable 'TA_SIGN_KEY is set by the build' run_optee reserved-variable "${tmp}/output/optee-bad"
expect_failure optee-no-config 'the payload has no other.toml' run_optee development "${tmp}/output/optee-bad" OPTEE_CONFIG=other.toml
expect_failure optee-no-profile 'no profile is selected; the optee target builds its profile qemu' \
  run_optee development "${tmp}/output/optee-bad" PROFILES=
expect_failure optee-unknown-profile 'the optee target has the profile qemu, got: imx95' \
  run_optee development "${tmp}/output/optee-bad" PROFILES=imx95
[[ ! -e "${tmp}/output/optee-bad/manifest.json" ]]
ok "optee: refused builds leave no manifest"

# run-qemu.sh boots the stack as it was built, with the secure world on.
optee_first="Booting optee under QEMU's emulation of Arm TrustZone: not rooted in hardware"
grep -qx "target='optee'" "${tmp}/output/optee/run-qemu.sh"
grep -qx "cmdline='console=ttyAMA0 loglevel=4 rdinit=/init'" "${tmp}/output/optee/run-qemu.sh"
check_runner "${tmp}/output/optee" optee 'Arm TrustZone' flash.bin
[[ ! -e "${tmp}/output/optee/secure.log" ]]
FAKE_QEMU_ARGS="${tmp}/optee-qemu.args" SECURE_LOG="${tmp}/optee-secure/secure.log" \
  run_runner optee-runner bash "${tmp}/output/optee/run-qemu.sh"
[[ "$runner_status" == 0 ]]
[[ "$(<"${tmp}/optee-runner.out")" == "$optee_first" ]]
[[ -f "${tmp}/optee-secure/secure.log" ]]
optee_args="$(tr '\n' ' ' < "${tmp}/optee-qemu.args")"
[[ "$optee_args" == "-M virt,secure=on,gic-version=3,acpi=off -cpu cortex-a57 -accel tcg,thread=multi -m 1024 -smp 2 -bios ${tmp}/output/optee/flash.bin -kernel ${tmp}/output/optee/Image -initrd ${tmp}/output/optee/initrd.cpio.gz -append console=ttyAMA0 loglevel=4 rdinit=/init -net none -nographic -monitor none -no-reboot -serial stdio -serial file:${tmp}/optee-secure/secure.log " ]]
if grep -q -e 'sev-snp-guest' -e 'tdx-guest' -e 'nitro' -e 'x-rme' "${tmp}/optee-qemu.args"; then
  printf 'run-qemu.sh of optee launches a guest of another TEE\n' >&2
  exit 1
fi
ok "optee: run-qemu.sh boots the firmware and the normal world with secure=on, the normal-world console on standard output and the secure world in a log"

FAKE_QEMU_ARGS="${tmp}/optee-qemu.args" CPU_COUNT=4 run_runner optee-runner-options bash "${tmp}/output/optee/run-qemu.sh" \
  --memory 2048 --timeout 30 --qemu "${qemu_bin}/qemu-system-aarch64" -- -d guest_errors
[[ "$runner_status" == 0 ]]
optee_args="$(tr '\n' ' ' < "${tmp}/optee-qemu.args")"
[[ "$optee_args" == *" -m 2048 -smp 4 "*" -serial file:${tmp}/output/optee/secure.log -d guest_errors " ]]
rm -f -- "${tmp}/output/optee/secure.log"
FAKE_QEMU_ARGS="${tmp}/optee-qemu.args" FAKE_QEMU_SLEEP=60 SECURE_LOG="${tmp}/optee-secure/secure.log" \
  run_runner optee-runner-timeout bash "${tmp}/output/optee/run-qemu.sh" --timeout 1
[[ "$runner_status" == 1 ]]
grep -q -F -- 'the guest did not power off within 1 seconds' "${tmp}/optee-runner-timeout.err"
FAKE_QEMU_VERSION=5.2.0 run_runner optee-runner-old-qemu bash "${tmp}/output/optee/run-qemu.sh"
[[ "$runner_status" == 1 ]]
grep -q -F -- 'is QEMU 5.2: the boot needs 6.0 or later' "${tmp}/optee-runner-old-qemu.err"
SECURE_LOG="${tmp}/optee-secure/secure.log/below" run_runner optee-runner-no-log bash "${tmp}/output/optee/run-qemu.sh"
[[ "$runner_status" == 1 ]]
grep -q -F -- 'cannot write the log of the secure world' "${tmp}/optee-runner-no-log.err"
(cd "${tmp}/output/optee" && sha256sum -c SHA256SUMS >/dev/null)
ok "optee run-qemu.sh: --memory, --qemu, CPU_COUNT and the arguments after --; exit status 1 after the timeout, for a QEMU that is too old and for a log that cannot be written"
fi

printf 'images smoke test passed: %d checks\n' "$checks"
