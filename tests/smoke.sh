#!/usr/bin/env bash
set -euo pipefail

images_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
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

# check_output DIR TARGET FAMILY ARTIFACTS MEASUREMENTS: the output contract.
check_output() {
  (cd "$1" && sha256sum -c SHA256SUMS >/dev/null)
  python3 - "$@" <<'PYEOF'
import hashlib
import json
import pathlib
import re
import sys

output = pathlib.Path(sys.argv[1])
target, family = sys.argv[2:4]
artifacts = sys.argv[4].split(",")
declared = sys.argv[5].split(",")

manifest = json.loads((output / "manifest.json").read_text())
assert manifest["target"] == target and manifest["family"] == family, manifest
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
assert measurements["target"] == target and measurements["family"] == family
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

# --- target contract --------------------------------------------------------

python3 - "$images_dir" <<'PYEOF'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
required = ("target", "family", "payload_kind", "payload_source", "artifacts", "measurements", "settings")
expected = {"trusty-qemu", "trusty-imx95", "nitro", "nitro-emu", "tdx", "cca-emu", "sev-snp", "cvm"}
targets = sorted((root / "extensions").glob("*/targets/*.pkrvars.hcl"))
assert expected == {path.name.split(".")[0] for path in targets}, targets
for path in targets:
    text = path.read_text()
    for name in required:
        assert re.search(rf"^{name}\s*=", text, re.M), f"{path.name} does not declare {name}"
    value = lambda name: re.search(rf'^{name}\s*=\s*"([^"]*)"', text, re.M).group(1)
    assert value("target") == path.name.split(".")[0], f"{path.name}: target does not match the file name"
    assert (root / "extensions" / value("family") / "pipeline.sh").is_file(), f"{path.name}: unknown family"
    assert (root / "extensions" / value("family") / "builder.sh").is_file(), f"{path.name}: family has no builder"
    assert value("payload_kind") in ("dir", "image", "binary"), f"{path.name}: bad payload_kind"
    for name in ("artifacts", "measurements"):
        assert re.search(rf'^{name}\s*=\s*\[\s*"[^"]+"', text, re.M), f"{path.name}: {name} is empty"
    if value("family") == "trusty":
        # The applet is the caller's: a built-in target names no app, crate or build flag of one.
        owned = re.findall(r"^\s*(trusty_app_name|trusty_vendor_crates|trusty_first_party_crates|trusty_build_env|trusty_extra_crate\w*)\s*=", text, re.M)
        assert not owned, f"{path.name} presets applet-specific settings: {owned}"
PYEOF
ok "every extensions/*/targets/*.pkrvars.hcl declares the common contract"

python3 - "$images_dir" <<'PYEOF'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
declared = set(re.findall(r'^variable\s+"([^"]+)"', (root / "packer/build/variables.pkr.hcl").read_text(), re.M))
# The guest architecture of a family: GUEST_ARCH of its pipeline, or the
# linux/amd64 builder platform of the Packer template for an EIF.
assets = {"x86_64": "teesta-linux-amd64", "aarch64": "teesta-linux-arm64"}
tools = {}
referenced = set()
for path in sorted((root / "extensions").glob("*/targets/*.pkrvars.hcl")):
    text = path.read_text()
    undeclared = set(re.findall(r"^([a-z_]+)\s*=", text, re.M)) - declared
    assert not undeclared, f"{path.name} sets variables the build template does not declare: {sorted(undeclared)}"
    assert "demo" not in text, f"{path.name} still declares a demo payload"
    value = lambda name: (re.search(rf'^{name}\s*=\s*"([^"]*)"', text, re.M) or [None, ""])[1]
    source = value("payload_source")
    if source:
        assert (root / source).exists(), f"{path.name}: payload_source {source} does not exist"
        referenced.add(source.split("/")[1] if source.startswith("examples/") else source)
    asset = value("guest_tool")
    if not asset:
        continue
    pipeline = (root / "extensions" / value("family") / "pipeline.sh").read_text()
    arch = re.search(r"^GUEST_ARCH=(\w+)$", pipeline, re.M)
    assert asset == assets[arch.group(1) if arch else "x86_64"], f"{path.name}: {asset} does not match the guest architecture"
    assert "GUEST_TOOL" in pipeline, f"{path.name}: the family pipeline does not pass the guest tool on"
    assert "PAYLOAD_KIND=none" in pipeline, f"{path.name}: the family pipeline does not handle a build without a payload"
    tools[path.name.split(".")[0]] = asset
assert tools == {
    "tdx": "teesta-linux-amd64",
    "sev-snp": "teesta-linux-amd64",
    "nitro": "teesta-linux-amd64",
    "nitro-emu": "teesta-linux-amd64",
    "cca-emu": "teesta-linux-arm64",
    "cvm": "teesta-linux-amd64",
}, tools
assert not {"demo_payload", "demo_payload_args", "demo"} & declared, "the build template still declares demo payload variables"
assert {"guest_tool", "guest_tool_path"} <= declared
samples = {path.name for path in (root / "examples").iterdir()} - {"extensions"}
assert samples <= referenced, f"sample payloads no target refers to: {sorted(samples - referenced)}"
assert (root / "examples/extensions/guest-banner/init.sh").is_file()
PYEOF
ok "guest tool contract: the TEESTA CLI for the guest architecture in every guest target, no demo payload"

make_plan() {
  env -u MAKEFLAGS -u MFLAGS -u MAKEOVERRIDES \
    make -n -C "$images_dir" build PACKER=packer GO=go GUEST_TOOL_DIR=.tools/guest-tool GUEST_TOOL= PAYLOAD= PAYLOAD_KIND= "$@"
}
make_plan TARGET=sev-snp > "${tmp}/make-sev.plan"
grep -q "GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath" "${tmp}/make-sev.plan"
grep -q -- '-o ".tools/guest-tool/teesta-linux-amd64" ./cmd/teesta' "${tmp}/make-sev.plan"
grep -q -- '-var "guest_tool_path=.tools/guest-tool/teesta-linux-amd64"' "${tmp}/make-sev.plan"
make_plan TARGET=cca-emu > "${tmp}/make-cca.plan"
grep -q "GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath" "${tmp}/make-cca.plan"
grep -q -- '-var "guest_tool_path=.tools/guest-tool/teesta-linux-arm64"' "${tmp}/make-cca.plan"
make_plan TARGET=tdx PAYLOAD=/srv/payload > "${tmp}/make-own.plan"
grep -q -- '-var "payload_source=/srv/payload"' "${tmp}/make-own.plan"
grep -q -- '-var "guest_tool_path=.tools/guest-tool/teesta-linux-amd64"' "${tmp}/make-own.plan"
make_plan TARGET=nitro PAYLOAD_KIND=image PAYLOAD=registry.example/app:1.0 > "${tmp}/make-image.plan"
grep -q -- '-var "payload_kind=image"' "${tmp}/make-image.plan"
make_plan TARGET=tdx GUEST_TOOL=/opt/teesta-linux-amd64 > "${tmp}/make-given.plan"
grep -q -- '-var "guest_tool_path=/opt/teesta-linux-amd64"' "${tmp}/make-given.plan"
make_plan TARGET=trusty-qemu > "${tmp}/make-trusty.plan"
for plan in sev cca own image given trusty; do
  if grep -q -e 'payload_source=.tools' -e 'demo' -e 'payload_ref' "${tmp}/make-${plan}.plan"; then
    printf 'make build passes a demo payload: %s\n' "$plan" >&2
    exit 1
  fi
done
for plan in given trusty; do
  if grep -q -e 'go build' "${tmp}/make-${plan}.plan"; then
    printf 'make build cross-builds a guest tool that is not needed: %s\n' "$plan" >&2
    exit 1
  fi
done
if grep -q -e 'guest_tool_path' "${tmp}/make-trusty.plan" || grep -q -e 'payload_source' "${tmp}/make-sev.plan"; then
  printf 'make build passes a guest tool to a target without one, or a payload to a build without one\n' >&2
  exit 1
fi
ok "make build: the guest tool is cross-built for the guest unless GUEST_TOOL names one; no payload unless given"

# --- trusty -----------------------------------------------------------------

trusty="${tmp}/trusty"
applet="${tmp}/applet"
extra="${tmp}/extra-crates"
keys="${tmp}/signing-keys"
fake_bin="${tmp}/bin"
crypto_repo_dir="${tmp}/extra-crate-repo"
bad_crypto_repo_dir="${tmp}/extra-crate-repo-without-rules"
crypto_repo="file://${crypto_repo_dir}"
bad_crypto_repo="file://${bad_crypto_repo_dir}"
mkdir -p "$trusty" "$keys" "$fake_bin"
cp -R "${fixtures}/trusty/applet" "$applet"
cp -R "${fixtures}/trusty/extra-crates" "$extra"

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

run_trusty() {
  local target="$1" output="$2" resolver="$3" kind="${4:-dir}" app="${5-fixture_ta}"
  local project mode registration anchor artifacts measurements extra_dir="" repo="$crypto_repo" ref="$crypto_commit"
  case "$resolver" in
    git-sha) ;;
    git-branch) ref=fixture-trusty ;;
    local) extra_dir="$extra" ;;
    empty)
      extra_dir="${tmp}/empty-crates"
      mkdir -p "$extra_dir"
      ;;
    bad-rules)
      repo="$bad_crypto_repo"
      ref="$bad_crypto_commit"
      ;;
    unknown-ref) ref=no-such-ref ;;
    *) printf 'unknown extra crate resolver fixture: %s\n' "$resolver" >&2; exit 2 ;;
  esac
  if [[ "$target" == trusty-qemu ]]; then
    project=qemu-generic-arm64-test-debug
    mode=builtin
    registration=trusty/device/arm/generic-arm64/project/generic-arm-inc.mk
    anchor=$'TRUSTY_BUILTIN_USER_TASKS := \\\n'
    artifacts=lk.bin,lk.elf
    measurements=sha256:lk.bin,sha256:lk.elf
  else
    project=generic-arm64
    mode=loadable
    registration=trusty/device/arm/generic-arm64/project/generic-arm64.mk
    anchor=""
    artifacts='{app}.app,{app}.elf'
    measurements='sha256:{app}.app,sha256:{app}.elf'
  fi

  TARGET="$target" \
  PAYLOAD_KIND="$kind" \
  PAYLOAD_SOURCE="$applet" \
  PAYLOAD_REF=applet \
  TRUSTY_SKIP_SYNC=true \
  CACHE_DIR="$trusty" \
  EXTRA_CRATES_DIR="$extra_dir" \
  TRUSTY_APP_NAME="$app" \
  TRUSTY_VENDOR_CRATES=alpha,beta \
  TRUSTY_FIRST_PARTY_CRATES=fixture_lib,fixture_opt \
  TRUSTY_BUILD_ENV=FIXTURE_FEATURE=true \
  TRUSTY_EXTRA_CRATE=extra_crypto \
  TRUSTY_EXTRA_CRATE_REPO="$repo" \
  TRUSTY_EXTRA_CRATE_REF="$ref" \
  TRUSTY_EXTRA_CRATE_SUBDIR=crates/extra_crypto \
  SIGNING_KEYS_DIR="$keys" \
  TRUSTY_MANIFEST_URL=fixture://manifest \
  TRUSTY_MANIFEST_BRANCH=fixture-main \
  TRUSTY_PROJECT="$project" \
  APP_MODE="$mode" \
  REGISTRATION_FILE="$registration" \
  REGISTRATION_ANCHOR="$anchor" \
  ARTIFACT_NAMES="$artifacts" \
  MEASUREMENT_NAMES="$measurements" \
  OUTPUT_DIR="$output" \
  HOST_UID="$(id -u)" \
  HOST_GID="$(id -g)" \
  bash "${images_dir}/extensions/trusty/pipeline.sh"
}

run_trusty trusty-qemu "${tmp}/output/trusty-qemu" git-sha > "${tmp}/trusty-qemu.log"
git -C "$trusty" diff --exit-code -- trusty/device/arm/generic-arm64/project/generic-arm-inc.mk >/dev/null
[[ -f "${tmp}/output/trusty-qemu/lk.bin" && -f "${tmp}/output/trusty-qemu/lk.elf" ]]
[[ -f "${trusty}/trusty/user/base/lib/alpha/src/lib.rs" ]]
[[ ! -f "${applet}/trusty/vendor/alpha/src/lib.rs" ]]
ok "trusty builtin: registration restored, vendor sources fetched into a temporary copy"
check_output "${tmp}/output/trusty-qemu" trusty-qemu trusty lk.bin,lk.elf sha256:lk.bin,sha256:lk.elf
[[ "$(measurement "${tmp}/output/trusty-qemu/measurements.json" sha256:lk.bin value)" == \
  "$(sha256sum "${tmp}/output/trusty-qemu/lk.bin" | cut -d ' ' -f 1)" ]]
grep -q '  BUILD_INFO.txt$' "${tmp}/output/trusty-qemu/SHA256SUMS"
python3 - "${tmp}/output/trusty-qemu/manifest.json" "$crypto_repo" "$crypto_commit" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["trusty"]["project"] == "qemu-generic-arm64-test-debug"
assert manifest["trusty"]["app_mode"] == "builtin"
assert manifest["trusty"]["extra_crate"] == {
    "name": "extra_crypto",
    "source": "git",
    "repo": sys.argv[2],
    "ref": sys.argv[3],
    "commit": sys.argv[3],
    "path": "crates/extra_crypto",
}
PYEOF
ok "trusty builtin: artifact digests and pinned extra crate provenance"

run_trusty trusty-imx95 "${tmp}/output/trusty-imx95" git-branch > "${tmp}/trusty-imx95.log"
git -C "$trusty" diff --exit-code -- trusty/device/arm/generic-arm64/project/generic-arm64.mk >/dev/null
check_output "${tmp}/output/trusty-imx95" trusty-imx95 trusty fixture_ta.app,fixture_ta.elf \
  sha256:fixture_ta.app,sha256:fixture_ta.elf
if find "${tmp}/output" -type f -name '*Key*' -print -quit | grep -q .; then
  printf 'signing key file was copied into output\n' >&2
  exit 1
fi
if grep -R -F -q 'fixture-private-key-not-for-output' "${tmp}/output"; then
  printf 'private key contents were copied into output\n' >&2
  exit 1
fi
ok "trusty loadable: {app} artifact names follow trusty_app_name, signing keys stay out of the output"

python3 - "${tmp}/output/trusty-imx95/manifest.json" "$crypto_commit" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["trusty"]["extra_crate"]["source"] == "git"
assert manifest["trusty"]["extra_crate"]["ref"] == "fixture-trusty"
assert manifest["trusty"]["extra_crate"]["commit"] == sys.argv[2]
assert any(item["name"] == "signing-public-key" for item in manifest["inputs"])
PYEOF
ok "trusty loadable: branch ref resolved to a recorded commit"

run_trusty trusty-qemu "${tmp}/output/local-override" local > "${tmp}/trusty-local.log"
python3 - "${tmp}/output/local-override/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["trusty"]["extra_crate"]["source"] == "local"
assert any(item["name"] == "extra_crypto" and item["digest"].startswith("sha256:") for item in manifest["inputs"])
assert manifest["trusty"]["extra_crate"]["path"].endswith("extra-crates/extra_crypto")
PYEOF
ok "trusty: local extra crate override"

expect_failure trusty-empty-override 'EXTRA_CRATES_DIR is set but does not contain extra_crypto' \
  run_trusty trusty-qemu "${tmp}/output/empty-override" empty
expect_failure trusty-missing-rules 'extra_crypto source at crates/extra_crypto is missing rules.mk' \
  run_trusty trusty-qemu "${tmp}/output/missing-rules" bad-rules
expect_failure trusty-unknown-ref 'could not fetch extra_crypto ref' \
  run_trusty trusty-qemu "${tmp}/output/unknown-ref" unknown-ref
expect_failure trusty-image-payload 'takes the applet source checkout as a dir payload' \
  run_trusty trusty-qemu "${tmp}/output/image-payload" git-sha image
expect_failure trusty-no-app-name 'trusty_app_name is not set' \
  run_trusty trusty-qemu "${tmp}/output/no-app-name" git-sha dir ""
expect_failure trusty-bad-app-name 'trusty_app_name must be a plain directory name' \
  run_trusty trusty-qemu "${tmp}/output/bad-app-name" git-sha dir ../fixture_ta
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

qemu_run="${trusty}/build-root/build-qemu-generic-arm64-test-debug/run"
python3 - "$qemu_run" <<'PYEOF'
import pathlib
import sys

runner = pathlib.Path(sys.argv[1])
runner.parent.mkdir(parents=True, exist_ok=True)
runner.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n")
runner.chmod(0o755)
PYEOF
qemu_args="$(TRUSTY_QEMU_IN_CONTAINER=true TRUSTY_SOURCE_DIR="$trusty" \
  TRUSTY_PROJECT=qemu-generic-arm64-test-debug ALTERNATE_QEMU=/opt/alternate-qemu \
  bash "${images_dir}/extensions/trusty/qemu-run.sh")"
[[ "$qemu_args" == $'--qemu\n/opt/alternate-qemu\n--\n-nographic' ]]
ok "trusty: QEMU runner arguments"

extension_order_dir="${tmp}/extension-order"
extension_order_family="${tmp}/extension-family"
extension_order_log="${tmp}/extension-order.log"
mkdir -p "${extension_order_dir}/stages" "$extension_order_family" "${tmp}/extension-tmp"
for stage in 10-one 20-two 50-three 60-four; do
  printf 'printf "family-%s\\n" >> "$ORDER_FILE"\n' "$stage" > "${extension_order_family}/${stage}.sh"
done
for stage in 05-before 35-between; do
  printf 'printf "extension-%s\\n" >> "$ORDER_FILE"\n' "$stage" > "${extension_order_dir}/stages/${stage}.sh"
done
PIPELINE_TMP="${tmp}/extension-tmp" EXTENSIONS_DIR="$extension_order_dir" ORDER_FILE="$extension_order_log" \
  bash -c 'source "$1/scripts/lib/common.sh"; run_stages "$2" 10-one.sh 20-two.sh; run_stages "$2" 50-three.sh 60-four.sh' \
  _ "$images_dir" "$extension_order_family"
[[ "$(<"$extension_order_log")" == $'extension-05-before\nfamily-10-one\nfamily-20-two\nextension-35-between\nfamily-50-three\nfamily-60-four' ]]
ok "extensions: stages run before the next higher family stage across split stage lists"

unused_guest_hooks="${tmp}/unused-guest-hooks"
mkdir -p "${unused_guest_hooks}/rootfs" "${tmp}/unused-guest-hooks-tmp"
PIPELINE_TMP="${tmp}/unused-guest-hooks-tmp" EXTENSIONS_DIR="$unused_guest_hooks" FAMILY=nitro ORDER_FILE="${tmp}/unused-order.log" \
  bash -c 'source "$1/scripts/lib/common.sh"; run_stages "$2" 10-one.sh' \
  _ "$images_dir" "$extension_order_family" > "${tmp}/unused-guest-hooks.log"
grep -q 'does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks.log"
for hooks in unused ""; do
  rm -rf "${tmp}/unused-guest-hooks-tmp"
  mkdir -p "${tmp}/unused-guest-hooks-tmp"
  PIPELINE_TMP="${tmp}/unused-guest-hooks-tmp" EXTENSIONS_DIR="$unused_guest_hooks" FAMILY=external GUEST_HOOKS="$hooks" ORDER_FILE="${tmp}/unused-order.log" \
    bash -c 'source "$1/scripts/lib/common.sh"; run_stages "$2" 10-one.sh' \
    _ "$images_dir" "$extension_order_family" > "${tmp}/unused-guest-hooks-${hooks:-default}.log"
done
grep -q 'family external does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks-unused.log"
if grep -q 'does not use rootfs/ or init.sh hooks' "${tmp}/unused-guest-hooks-default.log"; then
  printf 'a family of unknown kind was reported as not using guest hooks\n' >&2
  exit 1
fi
ok "extensions: unused guest hooks are reported by families without guest rootfs support"

late_extension="${tmp}/late-extension"
mkdir -p "${late_extension}/stages"
printf 'true\n' > "${late_extension}/stages/65-too-late.sh"
expect_failure extension-stage-too-late 'did not run before the family' \
  env PIPELINE_TMP="${tmp}/extension-tmp" EXTENSIONS_DIR="$late_extension" \
  bash -c 'source "$1/scripts/lib/common.sh"; verify_extension_stages' _ "$images_dir"

# --- nitro ------------------------------------------------------------------

run_nitro() {
  local target="$1" output="$2" kind="$3" source="$4" emu="${5:-false}" parent="${6:-}" artifacts
  artifacts=enclave.eif,build.json,pcrs.json
  [[ "$emu" != true ]] || artifacts+=,run-emu.sh,emulator.Dockerfile
  PATH="${fixtures}/bin:$PATH" \
  FAKE_DOCKER_LOG="${tmp}/docker.log" \
  TARGET="$target" \
  PAYLOAD_KIND="$kind" \
  PAYLOAD_SOURCE="$source" \
  PAYLOAD_REF="$(basename "$source")" \
  NITRO_EMU="$emu" \
  PARENT_CONFIG_DIR="$parent" \
  ARTIFACT_NAMES="$artifacts" \
  MEASUREMENT_NAMES=PCR0,PCR1,PCR2 \
  OUTPUT_DIR="$output" \
  HOST_UID="$(id -u)" \
  HOST_GID="$(id -g)" \
  bash "${images_dir}/extensions/nitro/pipeline.sh"
}

run_nitro nitro "${tmp}/output/nitro" image registry.example/app:1.0 > "${tmp}/nitro.log"
check_output "${tmp}/output/nitro" nitro nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/output/nitro/enclave.eif")" == 'fixture-eif:registry.example/app:1.0' ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR0 value)" == *0a00 ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR2 value)" == *0a02 ]]
[[ "$(measurement "${tmp}/output/nitro/measurements.json" PCR8 method)" == *'not signed'* ]]
[[ ! -e "${tmp}/output/nitro/run-emu.sh" ]]
ok "nitro: EIF from an image payload, PCR0/1/2 recorded from nitro-cli"

run_nitro nitro-emu "${tmp}/output/nitro-emu" dir "${fixtures}/payload/enclave" true "${fixtures}/nitro/parent" \
  > "${tmp}/nitro-emu.log"
check_output "${tmp}/output/nitro-emu" nitro-emu nitro \
  enclave.eif,build.json,pcrs.json,run-emu.sh,emulator.Dockerfile PCR0,PCR1,PCR2
grep -q -- "build -t tee-payload-nitro-emu:build ${fixtures}/payload/enclave" "${tmp}/docker.log"
[[ -x "${tmp}/output/nitro-emu/run-emu.sh" ]]
grep -q '  vsock-table.json$' "${tmp}/output/nitro-emu/SHA256SUMS"
[[ ! -e "${tmp}/output/nitro-emu/vsock-routes" ]]
ok "nitro-emu: directory payload built, emulator helpers and parent configuration packaged"

printf 'fixture enclave binary\n' > "${tmp}/enclave-binary"
chmod +x "${tmp}/enclave-binary"
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-binary.Dockerfile" \
  run_nitro nitro "${tmp}/output/nitro-binary" binary "${tmp}/enclave-binary" > "${tmp}/nitro-binary.log"
check_output "${tmp}/output/nitro-binary" nitro nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/nitro-binary.Dockerfile")" == $'FROM scratch\nCOPY payload /payload\nCMD ["/payload"]' ]]
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-demo.Dockerfile" PAYLOAD_ARGS='version --plain "quoted"' \
  run_nitro nitro "${tmp}/output/nitro-demo" binary "${tmp}/enclave-binary" > "${tmp}/nitro-demo.log"
check_output "${tmp}/output/nitro-demo" nitro nitro enclave.eif,build.json,pcrs.json PCR0,PCR1,PCR2
[[ "$(<"${tmp}/nitro-demo.Dockerfile")" == $'FROM scratch\nCOPY payload /payload\nCMD ["/payload", "version", "--plain", "\\"quoted\\""]' ]]
ok "nitro: binary payload wrapped in a scratch image, PAYLOAD_ARGS appended to its CMD"

expect_failure nitro-missing-image 'payload image not found' \
  run_nitro nitro "${tmp}/output/nitro-bad" image missing:latest
expect_failure nitro-no-dockerfile 'payload directory has no Dockerfile' \
  run_nitro nitro "${tmp}/output/nitro-bad" dir "${fixtures}/payload/no-dockerfile"
expect_failure nitro-not-executable 'payload binary is not executable' \
  run_nitro nitro "${tmp}/output/nitro-bad" binary "${fixtures}/payload/not-executable/run"
expect_failure nitro-no-payload 'payload_source is not set' \
  run_nitro nitro "${tmp}/output/nitro-bad" dir ""
[[ ! -e "${tmp}/output/nitro-bad/manifest.json" ]]
ok "nitro: refused payloads leave no manifest"

printf 'fixture guest tool\n' > "${tmp}/nitro-guest-tool"
chmod +x "${tmp}/nitro-guest-tool"
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-tool.Dockerfile" GUEST_TOOL="${tmp}/nitro-guest-tool" GUEST_TOOL_REF=teesta-linux-amd64 \
  run_nitro nitro "${tmp}/output/nitro-tool" dir "" > "${tmp}/nitro-tool.log"
(cd "${tmp}/output/nitro-tool" && sha256sum -c SHA256SUMS >/dev/null)
[[ "$(<"${tmp}/nitro-tool.Dockerfile")" == $'FROM scratch\nCOPY teesta /teesta/teesta\nCMD ["/teesta/teesta", "attest", "evidence", "--vsock", "3:9100", "--wait", "60s"]' ]]
python3 - "${tmp}/output/nitro-tool/manifest.json" "$(sha256sum "${tmp}/nitro-guest-tool" | cut -d ' ' -f 1)" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["payload"] == {"kind": "none", "reference": "none"}, manifest["payload"]
assert manifest["inputs"] == [
    {"name": "guest-tool", "kind": "binary", "reference": "teesta-linux-amd64", "digest": "sha256:" + sys.argv[2]}
], manifest["inputs"]
PYEOF
ok "nitro: without a payload the enclave image is the guest tool alone, which asks the parent for a request over vsock"

FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-tool-port.Dockerfile" GUEST_TOOL="${tmp}/nitro-guest-tool" ATTEST_VSOCK_PORT=7000 REQUEST_WAIT=5s \
  run_nitro nitro "${tmp}/output/nitro-tool-port" dir "" > "${tmp}/nitro-tool-port.log"
grep -q -F '"--vsock", "3:7000", "--wait", "5s"]' "${tmp}/nitro-tool-port.Dockerfile"
run_nitro_tool() {
  GUEST_TOOL="${tmp}/nitro-guest-tool" ATTEST_VSOCK_PORT="$1" REQUEST_WAIT="$2" run_nitro nitro "${tmp}/output/nitro-bad" dir ""
}
expect_failure nitro-heartbeat-port "attest_vsock_port 9000 is the port of the enclave's boot heartbeat" run_nitro_tool 9000 60s
expect_failure nitro-bad-port 'attest_vsock_port must be a vsock port number' run_nitro_tool parent 60s
expect_failure nitro-bad-wait 'request_wait must be a number of seconds' run_nitro_tool 9100 soon
[[ ! -e "${tmp}/output/nitro-bad/manifest.json" ]]
ok "nitro: the vsock port and the wait of the guest tool are settings, and the heartbeat port is refused"

# With a payload the tool is added to the payload's image; its command stays.
: > "${tmp}/docker.log"
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-payload-tool.Dockerfile" GUEST_TOOL="${tmp}/nitro-guest-tool" GUEST_TOOL_REF=teesta-linux-amd64 \
  run_nitro nitro "${tmp}/output/nitro-payload-tool" image registry.example/app:1.0 > "${tmp}/nitro-payload-tool.log"
[[ "$(<"${tmp}/nitro-payload-tool.Dockerfile")" == $'FROM registry.example/app:1.0\nCOPY teesta /teesta/teesta' ]]
[[ "$(<"${tmp}/output/nitro-payload-tool/enclave.eif")" == 'fixture-eif:tee-payload-nitro:guest-tool' ]]
python3 - "${tmp}/output/nitro-payload-tool/manifest.json" "$(sha256sum "${tmp}/nitro-guest-tool" | cut -d ' ' -f 1)" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
inputs = {item["name"]: item for item in manifest["inputs"]}
assert inputs["payload"]["kind"] == "image" and inputs["payload"]["reference"] == "app:1.0", inputs["payload"]
assert inputs["guest-tool"] == {"name": "guest-tool", "kind": "binary", "reference": "teesta-linux-amd64", "digest": "sha256:" + sys.argv[2]}, inputs["guest-tool"]
PYEOF
FAKE_DOCKER_DOCKERFILE="${tmp}/nitro-binary-tool.Dockerfile" GUEST_TOOL="${tmp}/nitro-guest-tool" \
  run_nitro nitro "${tmp}/output/nitro-binary-tool" binary "${tmp}/enclave-binary" > "${tmp}/nitro-binary-tool.log"
[[ "$(<"${tmp}/nitro-binary-tool.Dockerfile")" == $'FROM tee-payload-nitro:build\nCOPY teesta /teesta/teesta' ]]
ok "nitro: with a payload the guest tool is added to the payload's image and recorded as an input"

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

run_guest() {
  local family="$1" target="$2" output="$3" kind="$4" source="$5" artifacts="$6" measurements="$7"
  shift 7
  env PATH="${fixtures}/bin:$PATH" \
    FAKE_DOCKER_ROOTFS="${tmp}/image-rootfs" \
    TARGET="$target" \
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
    "$@" \
    bash "${images_dir}/extensions/${family}/pipeline.sh"
}
initrd_list() {
  gzip -dc "$1" | cpio -t --quiet
}
guest_artifacts=vmlinuz,initrd.cpio.gz,cmdline.txt
tdx_measurements=MRTD,RTMR0,RTMR1,RTMR2

run_guest tdx tdx "${tmp}/output/tdx" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" KERNEL_CMDLINE='console=ttyS0 rdinit=/init fixture=1' > "${tmp}/tdx.log"
check_output "${tmp}/output/tdx" tdx tdx "$guest_artifacts" "$tdx_measurements"
initrd_list "${tmp}/output/tdx/initrd.cpio.gz" > "${tmp}/tdx-initrd.list"
grep -qx 'init' "${tmp}/tdx-initrd.list"
grep -qx 'payload/run' "${tmp}/tdx-initrd.list"
grep -qx 'bin/busybox' "${tmp}/tdx-initrd.list"
gzip -dc "${tmp}/output/tdx/initrd.cpio.gz" | (mkdir -p "${tmp}/tdx-initrd" && cd "${tmp}/tdx-initrd" && cpio -i --quiet init)
grep -qx '/payload/run' "${tmp}/tdx-initrd/init"
[[ "$(<"${tmp}/output/tdx/cmdline.txt")" == 'console=ttyS0 rdinit=/init fixture=1' ]]
cmp -s "${tmp}/output/tdx/vmlinuz" "${fixtures}/guest/vmlinuz"
ok "tdx: payload, busybox and init staged into the initramfs"

banner_extension="${images_dir}/examples/extensions/guest-banner"
run_guest tdx tdx "${tmp}/output/tdx-extension" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" EXTENSIONS_DIR="$banner_extension" TEESTA_SCRIPTS_DIR="${images_dir}/scripts" \
  > "${tmp}/tdx-extension.log"
check_output "${tmp}/output/tdx-extension" tdx tdx "$guest_artifacts" "$tdx_measurements"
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

run_guest tdx tdx "${tmp}/output/tdx-again" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" KERNEL_CMDLINE='console=ttyS0 rdinit=/init fixture=1' > "${tmp}/tdx-again.log"
cmp -s "${tmp}/output/tdx/initrd.cpio.gz" "${tmp}/output/tdx-again/initrd.cpio.gz"
ok "tdx: the initramfs is reproducible"

run_guest tdx tdx "${tmp}/output/tdx-offline" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="${tmp}/no-such-firmware.fd" PATH="${fake_bin}:$PATH" > "${tmp}/tdx-offline.log"
check_output "${tmp}/output/tdx-offline" tdx tdx "$guest_artifacts" "$tdx_measurements"
for register in MRTD RTMR0 RTMR1 RTMR2; do
  [[ "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" status)" == not-computed ]]
  [[ -n "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" reason)" ]]
  [[ -z "$(measurement "${tmp}/output/tdx-offline/measurements.json" "$register" value)" ]]
done
ok "tdx: without firmware and tdx-measure every register is not-computed with a reason"

run_guest tdx tdx "${tmp}/output/tdx-not-tdvf" dir "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="${fixtures}/guest/vmlinuz" > "${tmp}/tdx-not-tdvf.log"
[[ "$(measurement "${tmp}/output/tdx-not-tdvf/measurements.json" MRTD status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/tdx-not-tdvf/measurements.json" MRTD reason)" == *'not an OVMF/TDVF image'* ]]
ok "tdx: a firmware without TDVF metadata yields no MRTD"

mkdir -p "${tmp}/image-rootfs/app" "${tmp}/image-rootfs/etc"
printf '#!/bin/sh\necho image payload\n' > "${tmp}/image-rootfs/app/serve"
chmod +x "${tmp}/image-rootfs/app/serve"
run_guest tdx tdx "${tmp}/output/tdx-image" image registry.example/app:1.0 "$guest_artifacts" "$tdx_measurements" \
  FIRMWARE="$tdvf" PAYLOAD_ENTRYPOINT=/app/serve PAYLOAD_ARGS='--listen 8080' > "${tmp}/tdx-image.log"
check_output "${tmp}/output/tdx-image" tdx tdx "$guest_artifacts" "$tdx_measurements"
initrd_list "${tmp}/output/tdx-image/initrd.cpio.gz" | grep -qx 'app/serve'
gzip -dc "${tmp}/output/tdx-image/initrd.cpio.gz" | (mkdir -p "${tmp}/tdx-image-initrd" && cd "${tmp}/tdx-image-initrd" && cpio -i --quiet init)
grep -qx '/app/serve --listen 8080' "${tmp}/tdx-image-initrd/init"
ok "tdx: container image payload exported into the initramfs"

printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' > "${tmp}/arm64-binary"
chmod +x "${tmp}/arm64-binary"
expect_failure tdx-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-not-executable 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/not-executable" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-dir 'payload directory not found' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${tmp}/no-such-payload" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-wrong-architecture 'is not built for x86_64' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" binary "${tmp}/arm64-binary" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-image 'payload image not found' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" image missing:latest "$guest_artifacts" "$tdx_measurements" \
  PAYLOAD_ENTRYPOINT=/app/serve
expect_failure tdx-image-without-entrypoint 'an image payload needs PAYLOAD_ENTRYPOINT' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" image registry.example/app:1.0 "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-unknown-kind 'PAYLOAD_KIND must be dir, image or binary' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" tarball "${fixtures}/payload/hello" "$guest_artifacts" "$tdx_measurements"
expect_failure tdx-missing-artifact 'declared artifact guest.efi was not produced' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},guest.efi" "$tdx_measurements" \
  FIRMWARE="$tdvf"
cp -R "${tmp}/output/tdx" "${tmp}/output/tdx-stale"
expect_failure tdx-stale-output 'payload entrypoint /payload/run is missing or not executable' \
  run_guest tdx tdx "${tmp}/output/tdx-stale" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" "$tdx_measurements"
[[ ! -e "${tmp}/output/tdx-stale/manifest.json" && ! -e "${tmp}/output/tdx-stale/SHA256SUMS" ]]
expect_failure tdx-missing-measurement 'declared measurements were not recorded: MRSEAM' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "$guest_artifacts" "${tdx_measurements},MRSEAM" \
  FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/tdx-bad/manifest.json" && ! -e "${tmp}/output/tdx-bad/SHA256SUMS" ]]
ok "tdx: refused builds leave no manifest"

# --- sev --------------------------------------------------------------------

run_guest sev sev-snp "${tmp}/output/sev-snp" binary "${fixtures}/payload/hello/run" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" SEV_VCPUS=2 > "${tmp}/sev.log"
check_output "${tmp}/output/sev-snp" sev-snp sev "$guest_artifacts" LAUNCH_DIGEST
initrd_list "${tmp}/output/sev-snp/initrd.cpio.gz" | grep -qx 'payload/run'
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST status)" == computed ]]
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST value)" =~ ^[0-9a-f]{96}$ ]]
[[ "$(measurement "${tmp}/output/sev-snp/measurements.json" LAUNCH_DIGEST method)" == *'--vcpus 2 --vcpu-type EPYC-v4'* ]]
ok "sev: binary payload staged, launch digest from sev-snp-measure"

# A binary payload is started with its arguments.
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' > "${tmp}/app-linux-amd64"
chmod +x "${tmp}/app-linux-amd64"
run_guest sev sev-snp "${tmp}/output/sev-args" binary "${tmp}/app-linux-amd64" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" PAYLOAD_ARGS='serve --port 8080' > "${tmp}/sev-args.log"
check_output "${tmp}/output/sev-args" sev-snp sev "$guest_artifacts" LAUNCH_DIGEST
gzip -dc "${tmp}/output/sev-args/initrd.cpio.gz" |
  (mkdir -p "${tmp}/sev-args-initrd" && cd "${tmp}/sev-args-initrd" && cpio -i -d --quiet init payload/run)
grep -qx '/payload/run serve --port 8080' "${tmp}/sev-args-initrd/init"
cmp -s "${tmp}/sev-args-initrd/payload/run" "${tmp}/app-linux-amd64"
if grep -q -e teesta -e insmod "${tmp}/sev-args-initrd/init"; then
  printf 'a build without a guest tool calls it in /init\n' >&2
  exit 1
fi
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
assert not [item for item in manifest["inputs"] if item["name"].startswith(("guest-tool", "module-"))], manifest["inputs"]
PYEOF
ok "sev: binary payload runs with its arguments and its digest is recorded in the manifest"

# The guest tool and the modules of the SEV-SNP guest interface go into every
# image. The module tree stands in for /lib/modules/<version> of the builder.
guest_tool="${tmp}/teesta-linux-amd64"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000guest tool' > "$guest_tool"
chmod +x "$guest_tool"
guest_modules="${tmp}/guest-modules/6.8.0-fixture"
mkdir -p "${guest_modules}/kernel/drivers/virt/coco/sev-guest"
printf 'fixture module tsm\n' > "${guest_modules}/kernel/drivers/virt/coco/tsm.ko"
printf 'fixture module sev-guest\n' > "${tmp}/sev-guest.ko"
if command -v zstd >/dev/null 2>&1; then
  zstd -q -c "${tmp}/sev-guest.ko" > "${guest_modules}/kernel/drivers/virt/coco/sev-guest/sev-guest.ko.zst"
else
  cp "${tmp}/sev-guest.ko" "${guest_modules}/kernel/drivers/virt/coco/sev-guest/sev-guest.ko"
fi
sev_artifacts="${guest_artifacts},firmware.fd,launch.json"
run_sev_tool() {
  local output="$1" kind="$2" source="$3"
  shift 3
  run_guest sev sev-snp "$output" "$kind" "$source" "$sev_artifacts" LAUNCH_DIGEST FIRMWARE="$tdvf" \
    GUEST_TOOL="$guest_tool" GUEST_TOOL_REF=teesta-linux-amd64 GUEST_MODULES_DIR="$guest_modules" "$@"
}

run_sev_tool "${tmp}/output/sev-tool" binary "${fixtures}/payload/hello/run" SEV_VCPUS=2 > "${tmp}/sev-tool.log"
check_output "${tmp}/output/sev-tool" sev-snp sev "$sev_artifacts" LAUNCH_DIGEST
initrd_list "${tmp}/output/sev-tool/initrd.cpio.gz" > "${tmp}/sev-tool-initrd.list"
for file in teesta/teesta lib/modules/teesta/tsm.ko lib/modules/teesta/sev-guest.ko lib/modules/teesta/modules.list payload/run; do
  grep -qx "$file" "${tmp}/sev-tool-initrd.list"
done
gzip -dc "${tmp}/output/sev-tool/initrd.cpio.gz" | (mkdir -p "${tmp}/sev-tool-initrd" && cd "${tmp}/sev-tool-initrd" &&
  cpio -i -d --quiet init teesta/teesta lib/modules/teesta/tsm.ko lib/modules/teesta/sev-guest.ko lib/modules/teesta/modules.list)
cmp -s "${tmp}/sev-tool-initrd/teesta/teesta" "$guest_tool"
[[ -x "${tmp}/sev-tool-initrd/teesta/teesta" ]]
cmp -s "${tmp}/sev-tool-initrd/lib/modules/teesta/sev-guest.ko" "${tmp}/sev-guest.ko"
[[ "$(<"${tmp}/sev-tool-initrd/lib/modules/teesta/modules.list")" == $'tsm.ko\nsev-guest.ko' ]]
python3 - "${tmp}/sev-tool-initrd/init" <<'PYEOF'
import pathlib
import sys

lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
order = [
    '/bin/busybox mount -t devtmpfs devtmpfs /dev',
    'error="$(/bin/busybox insmod /lib/modules/teesta/tsm.ko 2>&1)" || echo "tee-guest: tsm.ko not loaded: ${error##*: }"',
    'error="$(/bin/busybox insmod /lib/modules/teesta/sev-guest.ko 2>&1)" || echo "tee-guest: sev-guest.ko not loaded: ${error##*: }"',
    '/teesta/teesta attest evidence --request auto || echo "tee-guest: evidence collection failed with $?"',
    '/payload/run',
    '/bin/busybox poweroff -f',
]
positions = [lines.index(line) for line in order]
assert positions == sorted(positions), f"/init runs its steps in the wrong order: {positions}"
PYEOF
cmp -s "${tmp}/output/sev-tool/firmware.fd" "$tdvf"
python3 - "${tmp}/output/sev-tool" "$guest_tool" <<'PYEOF'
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
tool = hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
assert inputs["guest-tool"] == {"name": "guest-tool", "kind": "binary", "reference": "teesta-linux-amd64", "digest": "sha256:" + tool}
assert inputs["module-tsm"]["reference"] == "6.8.0-fixture/kernel/drivers/virt/coco/tsm.ko", inputs["module-tsm"]
assert inputs["module-sev-guest"]["reference"].startswith("6.8.0-fixture/kernel/drivers/virt/coco/sev-guest/sev-guest.ko")
assert inputs["module-sev-guest"]["digest"] == "sha256:" + hashlib.sha256(b"fixture module sev-guest\n").hexdigest()
assert manifest["payload"] == {"kind": "binary", "reference": "run"}, manifest["payload"]
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert {"firmware.fd", "launch.json"} <= summed, summed
PYEOF
[[ "$(measurement "${tmp}/output/sev-tool/measurements.json" LAUNCH_DIGEST method)" == *'--vcpus 2 --vcpu-type EPYC-v4'* ]]
ok "sev: guest tool and SEV-SNP modules in the initramfs and the manifest, evidence request answered before the payload"
ok "sev: firmware and launch.json packaged with the values of the measurement"

run_sev_tool "${tmp}/output/sev-tool-only" dir "" > "${tmp}/sev-tool-only.log"
(cd "${tmp}/output/sev-tool-only" && sha256sum -c SHA256SUMS >/dev/null)
grep -q 'no payload: the image only runs the guest tool' "${tmp}/sev-tool-only.log"
initrd_list "${tmp}/output/sev-tool-only/initrd.cpio.gz" > "${tmp}/sev-tool-only-initrd.list"
grep -qx 'teesta/teesta' "${tmp}/sev-tool-only-initrd.list"
if grep -q '^payload' "${tmp}/sev-tool-only-initrd.list"; then
  printf 'a build without a payload staged one\n' >&2
  exit 1
fi
gzip -dc "${tmp}/output/sev-tool-only/initrd.cpio.gz" | (mkdir -p "${tmp}/sev-tool-only-initrd" && cd "${tmp}/sev-tool-only-initrd" && cpio -i --quiet init)
[[ "$(tail -n 4 "${tmp}/sev-tool-only-initrd/init")" == $'/teesta/teesta attest evidence --request auto || echo "tee-guest: evidence collection failed with $?"\necho "tee-guest: no payload"\n/bin/busybox sync\n/bin/busybox poweroff -f' ]]
python3 - "${tmp}/output/sev-tool-only/manifest.json" <<'PYEOF'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert manifest["payload"] == {"kind": "none", "reference": "none"}, manifest["payload"]
names = [item["name"] for item in manifest["inputs"]]
assert "payload" not in names and {"guest-tool", "module-tsm", "module-sev-guest", "busybox", "kernel", "firmware"} <= set(names), names
PYEOF
[[ "$(measurement "${tmp}/output/sev-tool-only/measurements.json" LAUNCH_DIGEST status)" == computed ]]
ok "sev: without a payload the image only runs the guest tool and powers off"

run_sev_tool "${tmp}/output/sev-tool-again" dir "" > "${tmp}/sev-tool-again.log"
cmp -s "${tmp}/output/sev-tool-only/initrd.cpio.gz" "${tmp}/output/sev-tool-again/initrd.cpio.gz"
cmp -s "${tmp}/output/sev-tool-only/launch.json" "${tmp}/output/sev-tool-again/launch.json"
ok "sev: the initramfs with the guest tool is reproducible"

run_sev_tool "${tmp}/output/sev-no-modules" dir "" GUEST_MODULES= > "${tmp}/sev-no-modules.log"
if initrd_list "${tmp}/output/sev-no-modules/initrd.cpio.gz" | grep -q '^lib/modules'; then
  printf 'an empty guest_modules setting still installed modules\n' >&2
  exit 1
fi
initrd_list "${tmp}/output/sev-no-modules/initrd.cpio.gz" | grep -qx 'teesta/teesta'
ok "sev: an empty guest_modules setting installs the guest tool without modules"

printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' > "${tmp}/teesta-linux-arm64"
chmod +x "${tmp}/teesta-linux-arm64"
expect_failure sev-tool-arch 'is not built for x86_64' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_TOOL="${tmp}/teesta-linux-arm64"
expect_failure sev-tool-not-elf 'is not an ELF executable' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_TOOL="${fixtures}/payload/hello/run"
expect_failure sev-tool-missing 'guest tool not found' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_TOOL="${tmp}/no-such-tool"
expect_failure sev-module-missing 'kernel module ccp is not installed' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_MODULES=tsm,ccp
expect_failure sev-module-name 'invalid kernel module name' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_MODULES='tsm,../x'
expect_failure sev-modules-dir 'guest kernel modules not found' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" GUEST_MODULES_DIR="${tmp}/no-such-modules"
expect_failure sev-no-firmware-artifact 'no SEV firmware binary' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" FIRMWARE="${tmp}/no-such-firmware.fd"
expect_failure sev-launch-without-firmware 'launch.json artifact needs the firmware.fd artifact' \
  run_guest sev sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},launch.json" LAUNCH_DIGEST FIRMWARE="$tdvf"
expect_failure sev-bad-vcpus 'sev_vcpus must be a positive number' \
  run_sev_tool "${tmp}/output/sev-bad" dir "" SEV_VCPUS=two PATH="${fake_bin}:$PATH"
expect_failure sev-no-payload-no-tool 'payload_source is not set' \
  run_guest sev sev-snp "${tmp}/output/sev-bad" dir "" "$guest_artifacts" LAUNCH_DIGEST FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/sev-bad/manifest.json" && ! -e "${tmp}/output/sev-bad/SHA256SUMS" ]]
ok "sev: refused guest tools, modules and launch files leave no manifest"

# The tdx family carries the tool and the modules of the TDX guest interface,
# and packages the firmware and the launch parameters of its measurements.
printf 'fixture module tdx-guest\n' > "${guest_modules}/kernel/drivers/virt/coco/tdx-guest.ko"
tdx_artifacts="${guest_artifacts},firmware.fd,launch.json"
run_tdx_tool() {
  local output="$1" kind="$2" source="$3"
  shift 3
  run_guest tdx tdx "$output" "$kind" "$source" "$tdx_artifacts" "$tdx_measurements" FIRMWARE="$tdvf" \
    GUEST_TOOL="$guest_tool" GUEST_TOOL_REF=teesta-linux-amd64 GUEST_MODULES_DIR="$guest_modules" "$@"
}
run_tdx_tool "${tmp}/output/tdx-tool" dir "" > "${tmp}/tdx-tool.log"
(cd "${tmp}/output/tdx-tool" && sha256sum -c SHA256SUMS >/dev/null)
initrd_list "${tmp}/output/tdx-tool/initrd.cpio.gz" > "${tmp}/tdx-tool-initrd.list"
for file in teesta/teesta lib/modules/teesta/tsm.ko lib/modules/teesta/tdx-guest.ko lib/modules/teesta/modules.list; do
  grep -qx "$file" "${tmp}/tdx-tool-initrd.list"
done
if grep -q -e '^payload' -e 'sev-guest' "${tmp}/tdx-tool-initrd.list"; then
  printf 'the tdx image without a payload carries a payload or the module of another TEE\n' >&2
  exit 1
fi
gzip -dc "${tmp}/output/tdx-tool/initrd.cpio.gz" |
  (mkdir -p "${tmp}/tdx-tool-initrd" && cd "${tmp}/tdx-tool-initrd" && cpio -i -d --quiet init lib/modules/teesta/modules.list)
[[ "$(tr '\n' ' ' < "${tmp}/tdx-tool-initrd/lib/modules/teesta/modules.list")" == 'tsm.ko tdx-guest.ko ' ]]
grep -q '^/teesta/teesta attest evidence --request auto ' "${tmp}/tdx-tool-initrd/init"
grep -qx 'echo "tee-guest: no payload"' "${tmp}/tdx-tool-initrd/init"
cmp -s "${tmp}/output/tdx-tool/firmware.fd" "$tdvf"
python3 - "${tmp}/output/tdx-tool" <<'PYEOF'
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
manifest = json.loads((output / "manifest.json").read_text())
assert manifest["payload"] == {"kind": "none", "reference": "none"}, manifest["payload"]
names = [item["name"] for item in manifest["inputs"]]
assert names == ["busybox", "guest-tool", "module-tsm", "module-tdx-guest", "kernel", "firmware"], names
launch = json.loads((output / "launch.json").read_text())
assert launch == {
    "version": 1, "tee": "tdx", "firmware": "firmware.fd", "kernel": "vmlinuz", "initrd": "initrd.cpio.gz",
    "cmdline": "cmdline.txt", "vcpus": 1, "minMemoryMiB": 2817,
}, launch
summed = {line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()}
assert {"firmware.fd", "launch.json"} <= summed, summed
PYEOF
ok "tdx: the guest tool and the TDX modules are packaged; without a payload the image only runs the tool"

run_tdx_tool "${tmp}/output/tdx-launch" dir "${fixtures}/payload/hello" TDX_VCPUS=4 TDX_MIN_MEMORY_MIB=4096 > "${tmp}/tdx-launch.log"
check_output "${tmp}/output/tdx-launch" tdx tdx "$tdx_artifacts" "$tdx_measurements"
python3 - "${tmp}/output/tdx-launch/launch.json" <<'PYEOF'
import json
import sys

launch = json.load(open(sys.argv[1]))
assert launch["vcpus"] == 4 and launch["minMemoryMiB"] == 4096, launch
assert "cpuModel" not in launch and "kernelHashes" not in launch, launch
PYEOF
run_tdx_tool "${tmp}/output/tdx-tool-again" dir "" > "${tmp}/tdx-tool-again.log"
cmp -s "${tmp}/output/tdx-tool/initrd.cpio.gz" "${tmp}/output/tdx-tool-again/initrd.cpio.gz"
cmp -s "${tmp}/output/tdx-tool/launch.json" "${tmp}/output/tdx-tool-again/launch.json"
ok "tdx: firmware and launch.json packaged with the parameters of the measurements"

expect_failure tdx-bad-vcpus 'tdx_vcpus must be a positive number' \
  run_tdx_tool "${tmp}/output/tdx-bad" dir "" TDX_VCPUS=none
expect_failure tdx-bad-memory 'tdx_min_memory_mib must be a number of at least 256' \
  run_tdx_tool "${tmp}/output/tdx-bad" dir "" TDX_MIN_MEMORY_MIB=64
expect_failure tdx-missing-module 'kernel module ccp is not installed' \
  run_tdx_tool "${tmp}/output/tdx-bad" dir "" GUEST_MODULES=tsm,ccp
expect_failure tdx-no-firmware-artifact 'no TDVF firmware binary' \
  run_tdx_tool "${tmp}/output/tdx-bad" dir "" FIRMWARE="${tmp}/no-such-firmware.fd"
expect_failure tdx-launch-without-firmware 'launch.json artifact needs the firmware.fd artifact' \
  run_guest tdx tdx "${tmp}/output/tdx-bad" dir "${fixtures}/payload/hello" "${guest_artifacts},launch.json" "$tdx_measurements" FIRMWARE="$tdvf"
[[ ! -e "${tmp}/output/tdx-bad/manifest.json" && ! -e "${tmp}/output/tdx-bad/SHA256SUMS" ]]
ok "tdx: refused modules and launch files leave no manifest"

run_guest sev sev-snp "${tmp}/output/sev-offline" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="$tdvf" PATH="${fake_bin}:$PATH" > "${tmp}/sev-offline.log"
check_output "${tmp}/output/sev-offline" sev-snp sev "$guest_artifacts" LAUNCH_DIGEST
[[ "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST status)" == not-computed ]]
[[ "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST reason)" == *'sev-snp-measure is not installed'* ]]
[[ -z "$(measurement "${tmp}/output/sev-offline/measurements.json" LAUNCH_DIGEST value)" ]]
ok "sev: without sev-snp-measure the launch digest is not-computed with a reason"

run_guest sev sev-snp "${tmp}/output/sev-no-firmware" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  FIRMWARE="${tmp}/no-such-firmware.fd" > "${tmp}/sev-no-firmware.log"
[[ "$(measurement "${tmp}/output/sev-no-firmware/measurements.json" LAUNCH_DIGEST reason)" == *'no SEV firmware binary'* ]]
ok "sev: without firmware the launch digest is not-computed with a reason"

expect_failure sev-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest sev sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/no-entrypoint" "$guest_artifacts" LAUNCH_DIGEST
expect_failure sev-bad-format 'IMAGE_FORMAT must be direct or uki' \
  run_guest sev sev-snp "${tmp}/output/sev-bad" dir "${fixtures}/payload/hello" "$guest_artifacts" LAUNCH_DIGEST \
  IMAGE_FORMAT=qcow2

# --- cvm --------------------------------------------------------------------

python3 - "$images_dir" <<'PYEOF'
import json
import pathlib
import re
import sys

family = pathlib.Path(sys.argv[1]) / "extensions/cvm"
profiles = json.loads((family / "profiles.json").read_text())
target = (family / "targets/cvm.pkrvars.hcl").read_text()
services = re.search(r'^\s*services\s*=\s*"([^"]*)"', target, re.M).group(1).split(",")
assert services == list(profiles), (services, list(profiles))
declared = re.findall(r'"([^"]+)"', re.search(r"^measurements\s*=\s*\[(.*?)\]", target, re.M | re.S).group(1))
expected = [f"{name}.{register}" for name, profile in profiles.items() for register in profile["measurements"]]
assert declared == expected, (declared, expected)
artifacts = re.findall(r'"([^"]+)"', re.search(r"^artifacts\s*=\s*\[(.*?)\]", target, re.M).group(1))
for name, profile in profiles.items():
    assert profile["imageLink"] in ("measured", "via-vtpm", "none"), name
    assert profile["evidence"] and profile["dependsOn"] and profile["register"] and profile["instance"]["requires"], name
    assert profile["artifact"] in artifacts, f"{name}: {profile['artifact']} is not an artifact of the target"
# A service whose evidence covers the firmware of its provider only claims no image link.
assert {name for name, profile in profiles.items() if profile["imageLink"] == "none"} == {"aws-snp", "gcp-snp", "gcp-tdx"}
PYEOF
ok "cvm: the target declares the services, artifacts and measurements of its profiles"

# The disk tools and ukify are stand-ins here: the stand-in disk holds the
# image at its start. The real layout is checked where the real tools are.
cvm_services=aws-ec2,aws-snp,gcp-tdx,gcp-snp,azure-snp,azure-tdx
cvm_artifacts=disk.raw,disk.vhd,disk.raw.tar.gz,guest.efi,vmlinuz,initrd.cpio.gz,cmdline.txt,firmware.fd,launch.json,services.json
cvm_measurements=aws-ec2.PCR4,aws-ec2.PCR12,aws-snp.MEASUREMENT,gcp-tdx.MRTD,gcp-tdx.RTMR1,gcp-tdx.RTMR2,gcp-snp.MEASUREMENT,azure-snp.PCR11,azure-snp.PARAVISOR,azure-tdx.PCR11,azure-tdx.PARAVISOR
for module in nvme-core nvme hv_vmbus hv_storvsc; do
  printf 'fixture module %s\n' "$module" > "${guest_modules}/kernel/drivers/${module}.ko"
done
run_cvm() {
  local output="$1"
  shift
  run_guest cvm cvm "$output" dir "${fixtures}/payload/hello" "$cvm_artifacts" "$cvm_measurements" \
    PATH="${fixtures}/cvm/bin:${fixtures}/bin:$PATH" SERVICES="$cvm_services" FIRMWARE="$tdvf" SYSTEMD_MEASURE="${tmp}/no-systemd-measure" \
    GUEST_TOOL="$guest_tool" GUEST_TOOL_REF=teesta-linux-amd64 GUEST_MODULES_DIR="$guest_modules" \
    GUEST_MODULES=tsm,sev-guest,tdx-guest,nvme-core,nvme,hv_vmbus,hv_storvsc REQUEST_WAIT=10s "$@"
}

run_cvm "${tmp}/output/cvm" > "${tmp}/cvm.log"
check_output "${tmp}/output/cvm" cvm cvm "$cvm_artifacts" "$cvm_measurements"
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
assert list(services["services"]) == sorted(profiles), list(services["services"])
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
assert {"disk.raw", "disk.vhd", "disk.raw.tar.gz", "services.json", "launch.json", "firmware.fd"} <= summed, summed
PYEOF
gzip -dc "${tmp}/output/cvm/initrd.cpio.gz" | (mkdir -p "${tmp}/cvm-initrd" && cd "${tmp}/cvm-initrd" && cpio -i -d --quiet init teesta/teesta lib/modules/teesta/modules.list)
cmp -s "${tmp}/cvm-initrd/teesta/teesta" "$guest_tool"
[[ "$(tr '\n' ' ' < "${tmp}/cvm-initrd/lib/modules/teesta/modules.list")" == 'tsm.ko sev-guest.ko tdx-guest.ko nvme-core.ko nvme.ko hv_vmbus.ko hv_storvsc.ko ' ]]
grep -qxF '/teesta/teesta attest evidence --request auto --wait 10s || echo "tee-guest: evidence collection failed with $?"' "${tmp}/cvm-initrd/init"
ok "cvm: one disk, a fixed VHD and an oldgnu tar of it, services.json and the measurements of every service"

run_cvm "${tmp}/output/cvm-again" > "${tmp}/cvm-again.log"
for file in disk.raw disk.vhd disk.raw.tar.gz guest.efi services.json measurements.json; do
  cmp -s "${tmp}/output/cvm/${file}" "${tmp}/output/cvm-again/${file}" || { printf '%s differs between two builds\n' "$file" >&2; exit 1; }
done
ok "cvm: the same inputs give the same disk and the same formats, byte for byte"

# One service: only its disk format, its profile and its measurements, by
# the tool that defines them.
run_cvm "${tmp}/output/cvm-aws" SERVICES=aws-ec2 PATH="${fixtures}/cvm/tools:${fixtures}/cvm/bin:${fixtures}/bin:$PATH" > "${tmp}/cvm-aws.log"
check_output "${tmp}/output/cvm-aws" cvm cvm disk.raw,guest.efi,vmlinuz,initrd.cpio.gz,cmdline.txt,firmware.fd,launch.json,services.json aws-ec2.PCR4,aws-ec2.PCR12
[[ ! -e "${tmp}/output/cvm-aws/disk.vhd" && ! -e "${tmp}/output/cvm-aws/disk.raw.tar.gz" ]]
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

run_cvm "${tmp}/output/cvm-tool-fails" SERVICES=aws-ec2 FIXTURE_PCR_COMPUTE_FAILS=1 \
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
  run_cvm "${tmp}/output/cvm-real-disk" SERVICES=aws-ec2 PATH="${tmp}/cvm-ukify:${fixtures}/bin:$PATH" > "${tmp}/cvm-real-disk.log"
  python3 "${images_dir}/tests/check-disk.py" "${tmp}/output/cvm-real-disk/disk.raw" "${tmp}/output/cvm-real-disk/guest.efi" > /dev/null
  run_cvm "${tmp}/output/cvm-real-disk-again" SERVICES=aws-ec2 PATH="${tmp}/cvm-ukify:${fixtures}/bin:$PATH" > "${tmp}/cvm-real-disk-again.log"
  cmp -s "${tmp}/output/cvm-real-disk/disk.raw" "${tmp}/output/cvm-real-disk-again/disk.raw"
  ok "cvm: sgdisk, mkfs.vfat and mtools write a reproducible GPT disk with EFI/BOOT/BOOTX64.EFI"
else
  printf '# cvm: the disk layout was not checked here: sgdisk, mkfs.vfat and mtools are not all installed\n'
fi

expect_failure cvm-unknown-service "unknown service 'nope'" run_cvm "${tmp}/output/cvm-bad" SERVICES=aws-ec2,nope
expect_failure cvm-no-service 'required environment variable SERVICES is not set' run_cvm "${tmp}/output/cvm-bad" SERVICES=
expect_failure cvm-bad-disk-size 'disk_size_mib must be a multiple of 1024' run_cvm "${tmp}/output/cvm-bad" DISK_SIZE_MIB=100
expect_failure cvm-bad-request-wait 'request_wait must be a number of seconds' run_cvm "${tmp}/output/cvm-bad" REQUEST_WAIT=soon
[[ ! -e "${tmp}/output/cvm-bad/manifest.json" && ! -e "${tmp}/output/cvm-bad/SHA256SUMS" ]]
ok "cvm: refused builds leave no manifest"

# --- cloud scripts ------------------------------------------------------------

# The guard rails of scripts/cloud, with stand-ins for everything that would
# reach a provider.
cloud_output="${tmp}/cloud-output"
mkdir -p "$cloud_output"
cp "${tmp}/output/cvm/services.json" "$cloud_output/"
printf 'fixture disk\n' > "${cloud_output}/disk.raw"
(cd "$cloud_output" && sha256sum disk.raw services.json > SHA256SUMS)
cloud() {
  (
    set -euo pipefail
    # shellcheck source=scripts/cloud/common.sh
    source "${images_dir}/scripts/cloud/common.sh"
    "$@"
  )
}

expect_failure cloud-no-account 'no aws account: name the profile, project or subscription explicitly' cloud cloud_confirm aws "" us-east-2
expect_failure cloud-no-region 'no aws region: name it explicitly' cloud cloud_confirm aws lab ""
expect_failure cloud-not-confirmed 'set TEESTA_CLOUD_CONFIRM=aws:lab:us-east-2 to go ahead' cloud cloud_confirm aws lab us-east-2
expect_failure cloud-other-confirmation 'set TEESTA_CLOUD_CONFIRM=aws:lab:us-east-2 to go ahead' \
  env TEESTA_CLOUD_CONFIRM=aws:lab:eu-west-1 bash -c "source '${images_dir}/scripts/cloud/common.sh'; cloud_confirm aws lab us-east-2"
TEESTA_CLOUD_CONFIRM=aws:lab:us-east-2 cloud cloud_confirm aws lab us-east-2
ok "cloud: a run needs an account, a region and a confirmation that names both"

cloud_show_service() {
  cloud_load_service "$@"
  printf '%s|%s|%s|%s|%s|%s|%s\n' "$SERVICE_NAME" "$SERVICE_EVIDENCE" "$SERVICE_IMAGE_LINK" "$SERVICE_ARTIFACT" "$SERVICE_FORMAT" \
    "$(cloud_service_field "$SERVICE_REGISTER" bootMode)" "$(cloud_service_field "$SERVICE_INSTANCE" requires)"
}
[[ "$(cloud cloud_show_service "$cloud_output" aws-ec2 aws)" == 'aws-ec2|nitrotpm|measured|disk.raw|raw|uefi|NitroTPM' ]]
expect_failure cloud-artifact-not-built 'the disk artifact disk.raw.tar.gz of service gcp-tdx is not listed in SHA256SUMS' cloud cloud_show_service "$cloud_output" gcp-tdx gcp
expect_failure cloud-other-provider 'service aws-ec2 is a service of aws, not of gcp' cloud cloud_show_service "$cloud_output" aws-ec2 gcp
expect_failure cloud-unknown-service "the output has no service 'nope'" cloud cloud_show_service "$cloud_output" nope aws
expect_failure cloud-no-profiles 'is not an output directory with service profiles' cloud cloud_show_service "${tmp}/output/tdx" aws-ec2 aws
printf 'another disk\n' > "${cloud_output}/disk.raw"
expect_failure cloud-modified-output 'does not match its SHA256SUMS; nothing is uploaded from it' cloud cloud_show_service "$cloud_output" aws-ec2 aws
ok "cloud: only a service of an output that matches its checksums is used"

cloud_teardown_run() {
  cloud_delete_instance() { printf 'delete instance %s\n' "$1"; }
  cloud_delete_image() { printf 'delete image %s\n' "$1"; [[ -z "${IMAGE_IN_USE:-}" ]]; }
  cloud_delete_snapshot() { printf 'delete snapshot %s\n' "$1"; }
  if [[ -n "${RESUME:-}" ]]; then
    cloud_run_resume "$RESUME"
  else
    cloud_run_start aws
    cloud_created snapshot snap-1
    cloud_created image ami-1
    cloud_created instance i-1
    printf '%s\n' "$CLOUD_STATE" > "${tmp}/cloud-state-path"
  fi
  cloud_teardown
}
# The last resource goes first. One that cannot be removed stays on record,
# and the teardown says so and fails.
if TEESTA_CLOUD_STATE_DIR="${tmp}/cloud-state" IMAGE_IN_USE=1 cloud cloud_teardown_run > "${tmp}/cloud-teardown.out" 2> "${tmp}/cloud-teardown.err"; then
  printf 'a teardown that left a resource behind succeeded\n' >&2
  exit 1
fi
[[ "$(tr '\n' ' ' < "${tmp}/cloud-teardown.out")" == 'delete instance i-1 delete image ami-1 delete snapshot snap-1 ' ]]
cloud_state="$(<"${tmp}/cloud-state-path")"
[[ "$(<"$cloud_state")" == $'image\tami-1' ]]
grep -q 'NOT removed: image ami-1' "${tmp}/cloud-teardown.err"
grep -q "resources remain; they are listed in ${cloud_state}" "${tmp}/cloud-teardown.err"
[[ "$(basename "$cloud_state")" =~ ^teesta-[0-9]{8}t[0-9]{6}-[0-9a-f]{8}\.aws\.resources$ ]]
RESUME="$cloud_state" cloud cloud_teardown_run > "${tmp}/cloud-teardown-again.out" 2> "${tmp}/cloud-teardown-again.err"
[[ "$(<"${tmp}/cloud-teardown-again.out")" == 'delete image ami-1' && ! -e "$cloud_state" ]]
grep -q 'everything that run teesta-.* created was removed' "${tmp}/cloud-teardown-again.err"
expect_failure cloud-bad-record 'invalid resource record' cloud bash -c "source '${images_dir}/scripts/cloud/common.sh'; CLOUD_STATE='${tmp}/x'; cloud_created 'rm -rf' x"
ok "cloud: the teardown removes what a run created in reverse order and keeps a record of what remains"

cloud_fetch_console() {
  local calls
  calls="$(($(cat "${tmp}/cloud-fetch-calls" 2>/dev/null || echo 0) + 1))"
  printf '%s\n' "$calls" > "${tmp}/cloud-fetch-calls"
  printf 'boot messages\n-----BEGIN TEESTA EVIDENCE-----\nAAAA\n'
  ((calls < 3)) || printf -- '-----END TEESTA EVIDENCE-----\n'
}
TEESTA_CLOUD_POLL_SECONDS=0 cloud cloud_wait_for_evidence cloud_fetch_console "${tmp}/cloud-console.log" 5 2> /dev/null
[[ "$(<"${tmp}/cloud-fetch-calls")" == 3 ]]
grep -q -- '-----END TEESTA EVIDENCE-----' "${tmp}/cloud-console.log"
cloud_fetch_nothing() { printf 'boot messages\n'; }
if TEESTA_CLOUD_POLL_SECONDS=1 cloud cloud_wait_for_evidence cloud_fetch_nothing "${tmp}/cloud-silent.log" 1 2> "${tmp}/cloud-silent.err"; then
  printf 'a console without evidence was accepted\n' >&2
  exit 1
fi
grep -q 'no evidence on the console after 1 seconds' "${tmp}/cloud-silent.err"
[[ "$(<"${tmp}/cloud-silent.log")" == 'boot messages' ]]
mkdir -p "${tmp}/cloud-bin" "${tmp}/cloud-empty-bin"
printf '#!/bin/sh\necho "aws from PATH: $*"\n' > "${tmp}/cloud-bin/aws"
chmod +x "${tmp}/cloud-bin/aws"
[[ "$(PATH="${tmp}/cloud-bin:$PATH" cloud cloud_cli aws example/aws-cli:1 ec2 describe-images)" == 'aws from PATH: ec2 describe-images' ]]
for tool in bash env; do ln -s "$(command -v "$tool")" "${tmp}/cloud-empty-bin/${tool}"; done
expect_failure cloud-no-client 'aws is not installed, and neither is Docker to run it from example/aws-cli:1' \
  env PATH="${tmp}/cloud-empty-bin" bash -c "source '${images_dir}/scripts/cloud/common.sh'; cloud_cli aws example/aws-cli:1 ec2 describe-images"
ok "cloud: the console is polled until it holds evidence, and a provider client comes from PATH"

# --- cloud scripts: AWS ---------------------------------------------------------

# scripts/cloud/aws.sh against a stand-in for the AWS client: which calls it
# makes, with which parameters, and that it removes what it created.
aws_output="${tmp}/aws-output"
mkdir -p "$aws_output" "${tmp}/aws"
cp "${tmp}/output/cvm/services.json" "$aws_output/"
# Three 512 KiB blocks: data, zeros, data that ends inside the block.
{ head -c 524288 /dev/urandom; head -c 524288 /dev/zero; head -c 1000 /dev/urandom; } > "${aws_output}/disk.raw"
(cd "$aws_output" && sha256sum disk.raw services.json > SHA256SUMS)
# A request disk as `teesta attest request` writes it, and a stand-in for the
# teesta binary that goes to the parent instance of an enclave.
python3 - "${tmp}/aws/request.img" <<'PYEOF'
import json
import struct
import sys

body = json.dumps({"nonce": "ab" * 32, "tee": "nitrotpm"}).encode()
open(sys.argv[1], "wb").write((b"TEESTA-REQUEST-1\n" + struct.pack(">I", len(body)) + body).ljust(65536, b"\0"))
PYEOF
teesta_bin="${tmp}/aws/teesta"
printf '#!/bin/sh\necho stand-in\n' > "$teesta_bin"
chmod +x "$teesta_bin"
printf 'boot messages\n-----BEGIN TEESTA EVIDENCE-----\nAAAA\n-----END TEESTA EVIDENCE-----\n' > "${tmp}/aws/console-with-evidence"

# run_aws NAME COMMAND...: a run of aws.sh in its own state directory.
run_aws() {
  local name="$1"
  shift
  mkdir -p "${tmp}/aws/${name}"
  : > "${tmp}/aws/${name}/calls"
  PATH="${fixtures}/bin:$PATH" AWS_PROFILE=lab AWS_REGION=us-east-2 \
    TEESTA_CLOUD_CONFIRM="${AWS_CONFIRM-aws:lab:us-east-2}" TEESTA_CLOUD_STATE_DIR="${tmp}/aws/${name}/state" \
    TEESTA_CLOUD_POLL_SECONDS=0 TEESTA_CLOUD_TIMEOUT="${AWS_TIMEOUT:-0}" \
    FAKE_AWS_LOG="${tmp}/aws/${name}/calls" FAKE_AWS_DIR="${tmp}/aws/${name}" \
    FAKE_AWS_CONSOLE="${AWS_CONSOLE-${tmp}/aws/console-with-evidence}" \
    bash "${images_dir}/scripts/cloud/aws.sh" "$@"
}
aws_calls() {
  cut -d ' ' -f 1,2 "${tmp}/aws/$1/calls" | tr '\n' ';'
}

AWS_CONFIRM='' expect_failure aws-not-confirmed 'set TEESTA_CLOUD_CONFIRM=aws:lab:us-east-2 to go ahead' \
  run_aws not-confirmed run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/not-confirmed.log"
[[ ! -s "${tmp}/aws/not-confirmed/calls" ]]
expect_failure aws-other-provider-service 'service azure-snp is a service of azure, not of aws' \
  run_aws other-provider run "$aws_output" azure-snp "${tmp}/aws/request.img" "${tmp}/aws/other.log"
expect_failure aws-not-a-request-disk 'is not a request disk of teesta attest request' \
  run_aws not-a-request run "$aws_output" aws-ec2 "${aws_output}/disk.raw" "${tmp}/aws/not-a-request.log"
[[ ! -s "${tmp}/aws/not-a-request/calls" ]]
if run_aws usage run "$aws_output" aws-ec2 > /dev/null 2>&1; then exit 1; fi
ok "aws: nothing is created without the confirmation, for a service of another provider or with a file that is no request disk"

run_aws ec2 run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/ec2-console.log" 2> "${tmp}/aws/ec2.err"
[[ "$(aws_calls ec2)" == 'ebs start-snapshot;ebs put-snapshot-block;ebs put-snapshot-block;ebs complete-snapshot;ec2 wait;ec2 register-image;ec2 wait;ebs start-snapshot;ebs put-snapshot-block;ebs complete-snapshot;ec2 wait;ec2 create-security-group;ec2 run-instances;ec2 get-console-output;ec2 terminate-instances;ec2 wait;ec2 delete-security-group;ec2 delete-snapshot;ec2 deregister-image;ec2 delete-snapshot;' ]]
# The snapshot holds the disk: its blocks with data, at their indexes.
[[ "$(ls "${tmp}/aws/ec2/snap-0001")" == $'0\n2' ]]
cmp -s <(cat "${tmp}/aws/ec2/snap-0001/0"; head -c 524288 /dev/zero; head -c 1000 "${tmp}/aws/ec2/snap-0001/2") "${aws_output}/disk.raw"
cmp -s <(head -c 65536 "${tmp}/aws/ec2/snap-0003/0") "${tmp}/aws/request.img"
grep -q '^ebs start-snapshot --volume-size 1 .*Key=teesta-run,Value=teesta-' "${tmp}/aws/ec2/calls"
register="$(grep '^ec2 register-image' "${tmp}/aws/ec2/calls")"
for expected in '--architecture x86_64' '--boot-mode uefi' '--tpm-support v2.0' '--ena-support' 'Ebs={SnapshotId=snap-0001,' 'ResourceType=image,Tags=[{Key=teesta-run,Value=teesta-'; do
  [[ "$register" == *"$expected"* ]] || { printf 'register-image lacks %s: %s\n' "$expected" "$register" >&2; exit 1; }
done
launch="$(grep '^ec2 run-instances' "${tmp}/aws/ec2/calls")"
for expected in '--image-id ami-0002' '--instance-type m6a.large' '--security-group-ids sg-0004' '--instance-initiated-shutdown-behavior terminate' \
  'DeviceName=/dev/sdf,Ebs={SnapshotId=snap-0003,' '--metadata-options HttpEndpoint=disabled' 'ResourceType=instance,Tags=[{Key=teesta-run,' 'ResourceType=volume,Tags=[{Key=teesta-run,'; do
  [[ "$launch" == *"$expected"* ]] || { printf 'run-instances lacks %s: %s\n' "$expected" "$launch" >&2; exit 1; }
done
for unexpected in AmdSevSnp --key-name --iam-instance-profile --user-data --enclave-options; do
  [[ "$launch" != *"$unexpected"* ]] || { printf 'run-instances has %s: %s\n' "$unexpected" "$launch" >&2; exit 1; }
done
if grep -q 'authorize-security-group-ingress' "${tmp}/aws/ec2/calls"; then exit 1; fi
cmp -s "${tmp}/aws/ec2-console.log" "${tmp}/aws/console-with-evidence"
[[ -z "$(ls "${tmp}/aws/ec2/state")" ]]
grep -q 'everything that run teesta-.* created was removed' "${tmp}/aws/ec2.err"
ok "aws: an aws-ec2 run imports the disk block by block, registers a UEFI image with a TPM, launches without access from outside and removes everything"

run_aws snp run "$aws_output" aws-snp "${tmp}/aws/request.img" "${tmp}/aws/snp-console.log" 2> /dev/null
[[ "$(grep '^ec2 run-instances' "${tmp}/aws/snp/calls")" == *'--cpu-options AmdSevSnp=enabled'* ]]
[[ "$(grep '^ec2 register-image' "${tmp}/aws/snp/calls")" != *'--tpm-support'* ]]
INSTANCE_TYPE=c6a.large SUBNET_ID=subnet-1 run_aws subnet run "$aws_output" aws-snp "${tmp}/aws/request.img" "${tmp}/aws/subnet-console.log" 2> /dev/null
[[ "$(grep '^ec2 create-security-group' "${tmp}/aws/subnet/calls")" == *'--vpc-id vpc-0001'* ]]
[[ "$(grep '^ec2 run-instances' "${tmp}/aws/subnet/calls")" == *'--instance-type c6a.large'*'--subnet-id subnet-1'* ]]
ok "aws: an aws-snp run asks for SEV-SNP and no TPM; the instance type and the subnet can be given"

# A failure and a console without evidence still end with the teardown.
if FAKE_AWS_FAIL='ec2 run-instances' run_aws launch-fails run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/fail.log" 2> /dev/null; then exit 1; fi
[[ "$(aws_calls launch-fails)" == *'ec2 run-instances;ec2 delete-security-group;ec2 delete-snapshot;ec2 deregister-image;ec2 delete-snapshot;' ]]
if AWS_CONSOLE="${tmp}/aws/no-such-console" run_aws no-evidence run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/no-evidence.log" 2> "${tmp}/aws/no-evidence.err"; then exit 1; fi
grep -q 'no evidence on the console after 0 seconds' "${tmp}/aws/no-evidence.err"
[[ "$(<"${tmp}/aws/no-evidence.log")" == None && "$(aws_calls no-evidence)" == *'ec2 terminate-instances;'*'ec2 delete-snapshot;' ]]
# What cannot be removed stays on record, and the teardown command removes it later.
if FAKE_AWS_FAIL='ec2 deregister-image' run_aws stuck run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/stuck.log" 2> "${tmp}/aws/stuck.err"; then exit 1; fi
stuck_state="$(ls "${tmp}/aws/stuck/state"/*.resources)"
[[ "$(<"$stuck_state")" == $'image\tami-0002' ]]
grep -q 'NOT removed: image ami-0002' "${tmp}/aws/stuck.err"
run_aws stuck teardown "$stuck_state" 2> /dev/null
[[ "$(aws_calls stuck)" == 'ec2 deregister-image;' && ! -e "$stuck_state" ]]
ok "aws: a failed launch, a console without evidence and a resource that cannot be removed leave nothing unrecorded"

# In steps: register, launch with the state of the registration, teardown.
run_aws steps register "$aws_output" aws-ec2 > "${tmp}/aws/steps.out" 2> /dev/null
steps_image="$(sed -n 's/^image=//p' "${tmp}/aws/steps.out")"
steps_state="$(sed -n 's/^state=//p' "${tmp}/aws/steps.out")"
[[ "$steps_image" == ami-0002 && -f "$steps_state" && "$(aws_calls steps)" != *terminate* ]]
expect_failure aws-launch-without-state 'launch continues a run' \
  run_aws steps launch "$aws_output" aws-ec2 "$steps_image" "${tmp}/aws/request.img" "${tmp}/aws/steps-console.log"
TEESTA_CLOUD_STATE="$steps_state" run_aws steps launch "$aws_output" aws-ec2 "$steps_image" "${tmp}/aws/request.img" "${tmp}/aws/steps-console.log" > /dev/null 2>&1
[[ "$(cut -f 1 "$steps_state" | tr '\n' ' ')" == 'snapshot image snapshot security_group instance ' ]]
cmp -s "${tmp}/aws/steps-console.log" "${tmp}/aws/console-with-evidence"
TEESTA_CLOUD_KEEP=1 run_aws kept run "$aws_output" aws-ec2 "${tmp}/aws/request.img" "${tmp}/aws/kept.log" 2> "${tmp}/aws/kept.err"
grep -q 'TEESTA_CLOUD_KEEP=1: the resources of run' "${tmp}/aws/kept.err"
[[ "$(aws_calls kept)" != *terminate* && -n "$(ls "${tmp}/aws/kept/state"/*.resources)" ]]
run_aws steps teardown "$steps_state" 2> /dev/null
[[ ! -e "$steps_state" ]]
ok "aws: register, launch and teardown work as separate steps over one state file, and a run can keep its resources"

# The nitro target: the enclave image, the teesta binary and the request go
# to the parent instance on a volume; the parent prints the evidence.
aws_nitro="${tmp}/aws-nitro"
mkdir -p "$aws_nitro"
printf 'fixture enclave image\n' > "${aws_nitro}/enclave.eif"
(cd "$aws_nitro" && sha256sum enclave.eif > SHA256SUMS)
aws_nonce="$(printf 'cd%.0s' {1..32})"
printf 'teesta-parent: starting\n-----BEGIN TEESTA EVIDENCE-----\nAAAA\n-----END TEESTA EVIDENCE-----\nteesta-parent: done\n' > "${tmp}/aws/parent-console"
AWS_CONSOLE="${tmp}/aws/parent-console" run_aws enclave enclave "$aws_nitro" "$teesta_bin" "$aws_nonce" "${tmp}/aws/enclave-console.log" 2> /dev/null
[[ "$(aws_calls enclave)" == 'ebs start-snapshot;'*'ebs complete-snapshot;ec2 wait;ec2 create-security-group;ssm get-parameter;ec2 run-instances;ec2 get-console-output;ec2 terminate-instances;ec2 wait;ec2 delete-security-group;ec2 delete-snapshot;' ]]
parent="$(grep '^ec2 run-instances' "${tmp}/aws/enclave/calls")"
for expected in '--image-id ami-parent' '--instance-type m5.xlarge' '--enclave-options Enabled=true' 'DeviceName=/dev/sdf,Ebs={SnapshotId=snap-0001,' '--user-data file://'; do
  [[ "$parent" == *"$expected"* ]] || { printf 'the parent launch lacks %s: %s\n' "$expected" "$parent" >&2; exit 1; }
done
[[ "$parent" != *'--key-name'* && "$parent" != *'--iam-instance-profile'* ]]
# The volume is a tar archive of the request, the binary and the image.
aws_bundle() {
  local block
  mkdir -p "${tmp}/aws/$1/bundle"
  for block in $(ls "${tmp}/aws/$1/snap-0001" | sort -n); do cat "${tmp}/aws/$1/snap-0001/${block}"; done > "${tmp}/aws/$1/bundle.tar"
  tar -x -f "${tmp}/aws/$1/bundle.tar" -C "${tmp}/aws/$1/bundle"
}
aws_bundle enclave
cmp -s "${tmp}/aws/enclave/bundle/enclave.eif" "${aws_nitro}/enclave.eif"
cmp -s "${tmp}/aws/enclave/bundle/teesta" "$teesta_bin"
[[ "$(<"${tmp}/aws/enclave/bundle/run.env")" == "NONCE=${aws_nonce}"$'\nKEY_HASH=\nDEBUG=\nPORT=9100' ]]
bash -n "${tmp}/aws/enclave/user-data"
grep -q -F -- '--tee nitro' "${tmp}/aws/enclave/user-data"
grep -q -F -- 'nitro-cli run-enclave --eif-path /run/teesta/enclave.eif' "${tmp}/aws/enclave/user-data"
cmp -s "${tmp}/aws/enclave-console.log" "${tmp}/aws/parent-console"
ENCLAVE_DEBUG=1 KEY_HASH="$(printf 'ef%.0s' {1..32})" AWS_CONSOLE="${tmp}/aws/parent-console" \
  run_aws enclave-debug enclave "$aws_nitro" "$teesta_bin" "$aws_nonce" "${tmp}/aws/enclave-debug.log" 2> /dev/null
aws_bundle enclave-debug
grep -qx 'DEBUG=--debug-mode' "${tmp}/aws/enclave-debug/bundle/run.env"
grep -qx "KEY_HASH=$(printf 'ef%.0s' {1..32})" "${tmp}/aws/enclave-debug/bundle/run.env"
# A parent that finishes without evidence ends the wait as a failure at once.
printf 'teesta-parent: the enclave returned no evidence\nteesta-parent: done\n' > "${tmp}/aws/parent-console-none"
if AWS_TIMEOUT=600 TEESTA_CLOUD_POLL_SECONDS=0 AWS_CONSOLE="${tmp}/aws/parent-console-none" \
  run_aws enclave-none enclave "$aws_nitro" "$teesta_bin" "$aws_nonce" "${tmp}/aws/enclave-none.log" 2> "${tmp}/aws/enclave-none.err"; then exit 1; fi
grep -q 'the instance finished without evidence' "${tmp}/aws/enclave-none.err"
[[ "$(aws_calls enclave-none)" == *'ec2 terminate-instances;'* ]]
expect_failure aws-enclave-bad-nonce 'the nonce must be 16 to 64 bytes in lower-case hexadecimal' \
  run_aws enclave-bad enclave "$aws_nitro" "$teesta_bin" XYZ "${tmp}/aws/enclave-bad.log"
printf 'changed\n' >> "${aws_nitro}/enclave.eif"
expect_failure aws-enclave-modified 'does not match its SHA256SUMS; nothing is uploaded from it' \
  run_aws enclave-modified enclave "$aws_nitro" "$teesta_bin" "$aws_nonce" "${tmp}/aws/enclave-modified.log"
[[ ! -s "${tmp}/aws/enclave-modified/calls" ]]
ok "aws: an enclave run sends the image, the tool and the request to an enclave-enabled parent on a volume and reads the evidence from its console"

# --- cloud scripts: Google Cloud ------------------------------------------------

# scripts/cloud/gcp.sh against a stand-in for the gcloud client.
gcp_output="${tmp}/gcp-output"
mkdir -p "$gcp_output" "${tmp}/gcp"
cp "${tmp}/output/cvm/services.json" "$gcp_output/"
head -c 4096 /dev/urandom > "${gcp_output}/disk.raw"
tar --format=oldgnu -C "$gcp_output" -czf "${gcp_output}/disk.raw.tar.gz" disk.raw
(cd "$gcp_output" && sha256sum disk.raw disk.raw.tar.gz services.json > SHA256SUMS)
python3 - "${tmp}/gcp/request.img" <<'PYEOF'
import json
import struct
import sys

body = json.dumps({"nonce": "ab" * 32, "tee": "tdx"}).encode()
open(sys.argv[1], "wb").write((b"TEESTA-REQUEST-1\n" + struct.pack(">I", len(body)) + body).ljust(65536, b"\0"))
PYEOF
printf 'boot messages\n-----BEGIN TEESTA EVIDENCE-----\nAAAA\n-----END TEESTA EVIDENCE-----\n' > "${tmp}/gcp/console-with-evidence"

# run_gcp NAME COMMAND...: a run of gcp.sh in its own state directory.
run_gcp() {
  local name="$1"
  shift
  mkdir -p "${tmp}/gcp/${name}"
  : > "${tmp}/gcp/${name}/calls"
  PATH="${fixtures}/bin:$PATH" GCP_PROJECT=lab-project GCP_ZONE="${GCP_ZONE_FIXTURE-us-central1-a}" \
    TEESTA_CLOUD_CONFIRM="${GCP_CONFIRM-gcp:lab-project:us-central1-a}" TEESTA_CLOUD_STATE_DIR="${tmp}/gcp/${name}/state" \
    TEESTA_CLOUD_POLL_SECONDS=0 TEESTA_CLOUD_TIMEOUT=0 \
    FAKE_GCLOUD_LOG="${tmp}/gcp/${name}/calls" FAKE_GCLOUD_DIR="${tmp}/gcp/${name}" \
    FAKE_GCLOUD_CONSOLE="${GCP_CONSOLE-${tmp}/gcp/console-with-evidence}" \
    bash "${images_dir}/scripts/cloud/gcp.sh" "$@"
}
gcp_calls() {
  awk '{ if ($1 == "compute" || $2 == "buckets") print $1, $2, $3; else print $1, $2 }' "${tmp}/gcp/$1/calls" | tr '\n' ';'
}

GCP_CONFIRM='' expect_failure gcp-not-confirmed 'set TEESTA_CLOUD_CONFIRM=gcp:lab-project:us-central1-a to go ahead' \
  run_gcp not-confirmed run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/not-confirmed.log"
[[ ! -s "${tmp}/gcp/not-confirmed/calls" ]]
expect_failure gcp-other-provider-service 'service aws-ec2 is a service of aws, not of gcp' \
  run_gcp other-provider run "$gcp_output" aws-ec2 "${tmp}/gcp/request.img" "${tmp}/gcp/other.log"
GCP_ZONE_FIXTURE=us-central1 GCP_CONFIRM=gcp:lab-project:us-central1 expect_failure gcp-region-for-zone 'GCP_ZONE must be a zone such as us-central1-a' \
  run_gcp region run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/region.log"
expect_failure gcp-not-a-request-disk 'is not a request disk of teesta attest request' \
  run_gcp not-a-request run "$gcp_output" gcp-tdx "${gcp_output}/disk.raw" "${tmp}/gcp/not-a-request.log"
[[ ! -s "${tmp}/gcp/not-a-request/calls" ]]
if run_gcp usage run "$gcp_output" gcp-tdx > /dev/null 2>&1; then exit 1; fi
ok "gcp: nothing is created without the confirmation, for a service of another provider or with a file that is no request disk"

run_gcp tdx run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/tdx-console.log" 2> "${tmp}/gcp/tdx.err"
[[ "$(gcp_calls tdx)" == 'storage buckets create;storage cp;compute images create;storage cp;compute images create;compute instances create;compute instances get-serial-port-output;compute instances delete;compute images delete;compute images delete;storage rm;' ]]
grep -q '^storage buckets create gs://teesta-[0-9a-z-]* --location us-central1 --uniform-bucket-level-access$' "${tmp}/gcp/tdx/calls"
image="$(grep '^compute images create teesta-[0-9a-z-]*-gcp-tdx ' "${tmp}/gcp/tdx/calls")"
for expected in '--source-uri gs://teesta-' '-gcp-tdx.tar.gz' '--guest-os-features UEFI_COMPATIBLE,GVNIC,TDX_CAPABLE' '--labels teesta-run=teesta-'; do
  [[ "$image" == *"$expected"* ]] || { printf 'images create lacks %s: %s\n' "$expected" "$image" >&2; exit 1; }
done
[[ "$(grep '^compute images create teesta-[0-9a-z-]*-request ' "${tmp}/gcp/tdx/calls")" != *'--guest-os-features'* ]]
instance="$(grep '^compute instances create' "${tmp}/gcp/tdx/calls")"
for expected in '--zone us-central1-a' '--machine-type c3-standard-4' '--confidential-compute-type=TDX' '--maintenance-policy=TERMINATE' \
  'boot=yes,auto-delete=yes,image=projects/lab-project/global/images/teesta-' '-gcp-tdx,interface=NVME' '-request,interface=NVME' \
  '--network-interface no-address,nic-type=GVNIC' '--no-service-account' '--no-scopes' '--no-shielded-secure-boot' '--labels teesta-run=teesta-'; do
  [[ "$instance" == *"$expected"* ]] || { printf 'instances create lacks %s: %s\n' "$expected" "$instance" >&2; exit 1; }
done
for unexpected in '--metadata' '--service-account ' '--scopes ' '--tags' 'min-cpu-platform'; do
  [[ "$instance" != *"$unexpected"* ]] || { printf 'instances create has %s: %s\n' "$unexpected" "$instance" >&2; exit 1; }
done
if grep -q 'firewall' "${tmp}/gcp/tdx/calls"; then exit 1; fi
cmp -s "${tmp}/gcp/tdx-console.log" "${tmp}/gcp/console-with-evidence"
[[ -z "$(ls "${tmp}/gcp/tdx/state")" && -z "$(ls "${tmp}/gcp/tdx/buckets")" ]]
grep -q 'everything that run teesta-.* created was removed' "${tmp}/gcp/tdx.err"
ok "gcp: a gcp-tdx run uploads the disk archive, creates a TDX-capable image, launches without access from outside and removes everything"

# The request disk travels as an archive of a 1 GiB disk.raw that starts with the request.
TEESTA_CLOUD_KEEP=1 run_gcp snp run "$gcp_output" gcp-snp "${tmp}/gcp/request.img" "${tmp}/gcp/snp-console.log" 2> "${tmp}/gcp/snp.err"
grep -q 'TEESTA_CLOUD_KEEP=1: the resources of run' "${tmp}/gcp/snp.err"
snp_state="$(ls "${tmp}/gcp/snp/state"/*.resources)"
[[ "$(cut -f 1 "$snp_state" | tr '\n' ' ')" == 'bucket image image instance ' ]]
request_archive="$(ls "${tmp}/gcp/snp/buckets"/*/*-request.tar.gz)"
[[ "$(tar -tzvf "$request_archive" | awk '{ print $3, $6 }')" == '1073741824 disk.raw' ]]
cmp -s <(tar -xzOf "$request_archive" disk.raw | head -c 65536) "${tmp}/gcp/request.img"
cmp -s "$(ls "${tmp}/gcp/snp/buckets"/*/*-gcp-snp.tar.gz)" "${gcp_output}/disk.raw.tar.gz"
instance="$(grep '^compute instances create' "${tmp}/gcp/snp/calls")"
[[ "$instance" == *'--machine-type n2d-standard-2'*'--confidential-compute-type=SEV_SNP --min-cpu-platform AMD Milan'* ]]
[[ "$(grep '^compute images create teesta-[0-9a-z-]*-gcp-snp ' "${tmp}/gcp/snp/calls")" == *'UEFI_COMPATIBLE,GVNIC,SEV_SNP_CAPABLE'* ]]
run_gcp snp teardown "$snp_state" 2> /dev/null
[[ "$(gcp_calls snp)" == 'compute instances delete;compute images delete;compute images delete;storage rm;' && ! -e "$snp_state" ]]
ok "gcp: a gcp-snp run asks for SEV-SNP on AMD Milan; the request disk is an archive of a whole GiB; a kept run is removed by the teardown"

if FAKE_GCLOUD_FAIL='compute instances create' run_gcp launch-fails run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/fail.log" 2> /dev/null; then exit 1; fi
[[ "$(gcp_calls launch-fails)" == *'compute instances create;compute images delete;compute images delete;storage rm;' ]]
if GCP_CONSOLE="${tmp}/gcp/no-such-console" run_gcp no-evidence run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/no-evidence.log" 2> "${tmp}/gcp/no-evidence.err"; then exit 1; fi
grep -q 'no evidence on the console after 0 seconds' "${tmp}/gcp/no-evidence.err"
[[ "$(gcp_calls no-evidence)" == *'compute instances delete;'*'storage rm;' ]]
if FAKE_GCLOUD_FAIL='storage rm' run_gcp stuck run "$gcp_output" gcp-tdx "${tmp}/gcp/request.img" "${tmp}/gcp/stuck.log" 2> "${tmp}/gcp/stuck.err"; then exit 1; fi
stuck_state="$(ls "${tmp}/gcp/stuck/state"/*.resources)"
[[ "$(cut -f 1 "$stuck_state")" == bucket ]]
grep -q 'NOT removed: bucket teesta-' "${tmp}/gcp/stuck.err"
run_gcp steps register "$gcp_output" gcp-tdx > "${tmp}/gcp/steps.out" 2> /dev/null
steps_image="$(sed -n 's/^image=//p' "${tmp}/gcp/steps.out")"
steps_state="$(sed -n 's/^state=//p' "${tmp}/gcp/steps.out")"
[[ "$steps_image" == teesta-*-gcp-tdx && -f "$steps_state" ]]
expect_failure gcp-launch-without-state 'launch continues a run' \
  run_gcp steps launch "$gcp_output" gcp-tdx "$steps_image" "${tmp}/gcp/request.img" "${tmp}/gcp/steps-console.log"
TEESTA_CLOUD_STATE="$steps_state" run_gcp steps launch "$gcp_output" gcp-tdx "$steps_image" "${tmp}/gcp/request.img" "${tmp}/gcp/steps-console.log" > /dev/null 2>&1
# The launch of a later step uses the bucket of the registration.
[[ "$(cut -f 1 "$steps_state" | tr '\n' ' ')" == 'bucket image image instance ' && "$(gcp_calls steps)" != *'storage buckets create'* ]]
run_gcp steps teardown "$steps_state" 2> /dev/null
[[ ! -e "$steps_state" ]]
ok "gcp: a failed launch, a console without evidence and a bucket that cannot be removed leave nothing unrecorded; the steps share one state file"

# --- cloud scripts: Azure ---------------------------------------------------------

# scripts/cloud/azure.sh against a stand-in for the az client.
azure_output="${tmp}/azure-output"
mkdir -p "$azure_output" "${tmp}/azure"
cp "${tmp}/output/cvm/services.json" "$azure_output/"
python3 - "${azure_output}/disk.vhd" "${tmp}/azure/request.img" <<'PYEOF'
import json
import os
import struct
import sys

# A stand-in for disk.vhd: one MiB of data and a footer with the cookie.
open(sys.argv[1], "wb").write(os.urandom(1 << 20) + b"conectix".ljust(512, b"\0"))
body = json.dumps({"nonce": "ab" * 32, "tee": "azure-vtpm"}).encode()
open(sys.argv[2], "wb").write((b"TEESTA-REQUEST-1\n" + struct.pack(">I", len(body)) + body).ljust(65536, b"\0"))
PYEOF
(cd "$azure_output" && sha256sum disk.vhd services.json > SHA256SUMS)
printf 'boot messages\n-----BEGIN TEESTA EVIDENCE-----\nAAAA\n-----END TEESTA EVIDENCE-----\n' > "${tmp}/azure/console-with-evidence"

# run_azure NAME COMMAND...: a run of azure.sh in its own state directory.
run_azure() {
  local name="$1"
  shift
  mkdir -p "${tmp}/azure/${name}"
  : > "${tmp}/azure/${name}/calls"
  PATH="${fixtures}/bin:$PATH" AZURE_SUBSCRIPTION=lab-subscription AZURE_LOCATION="${AZURE_LOCATION_FIXTURE-westeurope}" \
    TEESTA_CLOUD_CONFIRM="${AZURE_CONFIRM-azure:lab-subscription:westeurope}" TEESTA_CLOUD_STATE_DIR="${tmp}/azure/${name}/state" \
    TEESTA_CLOUD_POLL_SECONDS=0 TEESTA_CLOUD_TIMEOUT=0 \
    FAKE_AZ_LOG="${tmp}/azure/${name}/calls" FAKE_AZ_DIR="${tmp}/azure/${name}" \
    FAKE_AZ_CONSOLE="${AZURE_CONSOLE-${tmp}/azure/console-with-evidence}" \
    bash "${images_dir}/scripts/cloud/azure.sh" "$@"
}
azure_calls() {
  sed 's/ --.*//' "${tmp}/azure/$1/calls" | tr '\n' ';'
}

AZURE_CONFIRM='' expect_failure azure-not-confirmed 'set TEESTA_CLOUD_CONFIRM=azure:lab-subscription:westeurope to go ahead' \
  run_azure not-confirmed run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/not-confirmed.log"
[[ ! -s "${tmp}/azure/not-confirmed/calls" ]]
expect_failure azure-other-provider-service 'service gcp-tdx is a service of gcp, not of azure' \
  run_azure other-provider run "$azure_output" gcp-tdx "${tmp}/azure/request.img" "${tmp}/azure/other.log"
AZURE_LOCATION_FIXTURE='West Europe' AZURE_CONFIRM='azure:lab-subscription:West Europe' expect_failure azure-display-name-for-location 'AZURE_LOCATION must be a region name such as westeurope' \
  run_azure location run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/location.log"
expect_failure azure-not-a-request-disk 'is not a request disk of teesta attest request' \
  run_azure not-a-request run "$azure_output" azure-snp "${azure_output}/disk.vhd" "${tmp}/azure/not-a-request.log"
# The image exists by then; its resource group is removed again.
[[ "$(azure_calls not-a-request)" == *'sig image-version create;group delete;' && -z "$(ls "${tmp}/azure/not-a-request/groups")" ]]
if run_azure usage run "$azure_output" azure-snp > /dev/null 2>&1; then exit 1; fi
[[ ! -s "${tmp}/azure/usage/calls" ]]
ok "azure: nothing is created without the confirmation or for a service of another provider, and a refused request leaves nothing behind"

run_azure snp run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/snp-console.log" 2> "${tmp}/azure/snp.err"
[[ "$(azure_calls snp)" == 'group create;storage account create;storage container create;storage account show;storage blob upload;sig create;sig image-definition create;sig image-version create;storage account show;storage blob upload;disk create;vm create;vm boot-diagnostics enable;vm restart;vm boot-diagnostics get-boot-log;group delete;' ]]
grep -q '^group create --name teesta-[0-9a-z-]* --location westeurope --tags teesta-run=teesta-' "${tmp}/azure/snp/calls"
account="$(grep '^storage account create' "${tmp}/azure/snp/calls")"
for expected in '--sku Standard_LRS' '--allow-blob-public-access false' '--min-tls-version TLS1_2'; do
  [[ "$account" == *"$expected"* ]] || { printf 'storage account create lacks %s: %s\n' "$expected" "$account" >&2; exit 1; }
done
definition="$(grep '^sig image-definition create' "${tmp}/azure/snp/calls")"
for expected in '--gallery-image-definition azure-snp' '--os-type Linux' '--os-state Specialized' '--hyper-v-generation V2' '--architecture x64' \
  '--features SecurityType=ConfidentialVmSupported'; do
  [[ "$definition" == *"$expected"* ]] || { printf 'image-definition create lacks %s: %s\n' "$expected" "$definition" >&2; exit 1; }
done
[[ "$(grep '^sig image-version create' "${tmp}/azure/snp/calls")" == *'--os-vhd-uri https://'*'.blob.fixture.invalid/disks/azure-snp.vhd'* ]]
vm="$(grep '^vm create' "${tmp}/azure/snp/calls")"
for expected in '--specialized' '--size Standard_DC2as_v5' '--security-type ConfidentialVM' '--enable-secure-boot false' '--enable-vtpm true' \
  '--os-disk-security-encryption-type VMGuestStateOnly' '--public-ip-address  --nsg-rule NONE' '/providers/Microsoft.Compute/disks/teesta-' \
  '/images/azure-snp/versions/1.0.0' '--tags teesta-run=teesta-'; do
  [[ "$vm" == *"$expected"* ]] || { printf 'vm create lacks %s: %s\n' "$expected" "$vm" >&2; exit 1; }
done
for unexpected in '--admin-username' '--admin-password' '--ssh-key' '--generate-ssh-keys' '--assign-identity' '--custom-data' '--user-data'; do
  [[ "$vm" != *"$unexpected"* ]] || { printf 'vm create has %s: %s\n' "$unexpected" "$vm" >&2; exit 1; }
done
if grep -q -e '^network' -e 'open-port' -e 'role assignment' "${tmp}/azure/snp/calls"; then exit 1; fi
cmp -s "${tmp}/azure/snp-console.log" "${tmp}/azure/console-with-evidence"
[[ -z "$(ls "${tmp}/azure/snp/state")" && -z "$(ls "${tmp}/azure/snp/groups")" ]]
grep -q 'everything that run teesta-.* created was removed' "${tmp}/azure/snp.err"
ok "azure: an azure-snp run uploads the VHD, registers a specialized confidential image, launches without access from outside and removes its resource group"

# The request travels as a fixed-size VHD of a whole MiB that starts with the request.
TEESTA_CLOUD_KEEP=1 run_azure tdx run "$azure_output" azure-tdx "${tmp}/azure/request.img" "${tmp}/azure/tdx-console.log" 2> "${tmp}/azure/tdx.err"
grep -q 'TEESTA_CLOUD_KEEP=1: the resources of run' "${tmp}/azure/tdx.err"
tdx_state="$(ls "${tmp}/azure/tdx/state"/*.resources)"
[[ "$(cut -f 1 "$tdx_state" | tr '\n' ' ')" == 'resource_group ' ]]
request_vhd="$(ls "${tmp}/azure/tdx/blobs"/*-request.vhd)"
[[ "$(stat -c %s "$request_vhd")" == $(((1 << 20) + 512)) ]]
cmp -s <(head -c 65536 "$request_vhd") "${tmp}/azure/request.img"
python3 - "$request_vhd" <<'PYEOF'
import struct
import sys

footer = open(sys.argv[1], "rb").read()[-512:]
cookie, _, version, offset, stamp, _, _, _, original, current, _, _, _, disk_type, checksum = struct.unpack_from(">8sIIQI4sI4sQQHBBII", footer)
assert (cookie, version, offset, stamp, disk_type, original, current) == (b"conectix", 0x00010000, 0xFFFFFFFFFFFFFFFF, 0, 2, 1 << 20, 1 << 20), footer[:64]
assert checksum == ~(sum(footer) - sum(footer[64:68])) & 0xFFFFFFFF, "footer checksum"
PYEOF
cmp -s "${tmp}/azure/tdx/blobs/azure-tdx.vhd" "${azure_output}/disk.vhd"
[[ "$(grep '^vm create' "${tmp}/azure/tdx/calls")" == *'--size Standard_DC2es_v5'* ]]
[[ "$(grep '^sig image-definition create' "${tmp}/azure/tdx/calls")" == *'--gallery-image-definition azure-tdx'* ]]
run_azure tdx teardown "$tdx_state" 2> /dev/null
[[ "$(azure_calls tdx)" == 'group delete;' && ! -e "$tdx_state" && -z "$(ls "${tmp}/azure/tdx/groups")" ]]
INSTANCE_TYPE=Standard_EC4es_v5 run_azure size run "$azure_output" azure-tdx "${tmp}/azure/request.img" "${tmp}/azure/size-console.log" 2> /dev/null
[[ "$(grep '^vm create' "${tmp}/azure/size/calls")" == *'--size Standard_EC4es_v5'* ]]
ok "azure: an azure-tdx run takes a TDX size; the request disk is a fixed-size VHD; a kept run is removed by the teardown"

if FAKE_AZ_FAIL='vm create' run_azure launch-fails run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/fail.log" 2> /dev/null; then exit 1; fi
[[ "$(azure_calls launch-fails)" == *'vm create;group delete;' && -z "$(ls "${tmp}/azure/launch-fails/state")" ]]
if FAKE_AZ_FAIL='storage account create' run_azure account-fails run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/account-fail.log" 2> /dev/null; then exit 1; fi
# The resource group existed before the storage account failed: it is removed.
[[ "$(azure_calls account-fails)" == 'group create;storage account create;group delete;' ]]
if AZURE_CONSOLE="${tmp}/azure/no-such-console" run_azure no-evidence run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/no-evidence.log" 2> "${tmp}/azure/no-evidence.err"; then exit 1; fi
grep -q 'no evidence on the console after 0 seconds' "${tmp}/azure/no-evidence.err"
[[ "$(azure_calls no-evidence)" == *'vm boot-diagnostics get-boot-log;group delete;' ]]
if FAKE_AZ_FAIL='group delete' run_azure stuck run "$azure_output" azure-snp "${tmp}/azure/request.img" "${tmp}/azure/stuck.log" 2> "${tmp}/azure/stuck.err"; then exit 1; fi
stuck_state="$(ls "${tmp}/azure/stuck/state"/*.resources)"
[[ "$(cut -f 1 "$stuck_state")" == resource_group ]]
grep -q 'NOT removed: resource group teesta-' "${tmp}/azure/stuck.err"
run_azure steps register "$azure_output" azure-snp > "${tmp}/azure/steps.out" 2> /dev/null
steps_image="$(sed -n 's/^image=//p' "${tmp}/azure/steps.out")"
steps_state="$(sed -n 's/^state=//p' "${tmp}/azure/steps.out")"
[[ "$steps_image" == /subscriptions/lab-subscription/resourceGroups/teesta-*/images/azure-snp/versions/1.0.0 && -f "$steps_state" ]]
expect_failure azure-launch-without-state 'launch continues a run' \
  run_azure steps launch "$azure_output" azure-snp "$steps_image" "${tmp}/azure/request.img" "${tmp}/azure/steps-console.log"
TEESTA_CLOUD_STATE="$steps_state" run_azure steps launch "$azure_output" azure-snp "$steps_image" "${tmp}/azure/request.img" "${tmp}/azure/steps-console.log" > /dev/null 2>&1
# The launch of a later step uses the resource group and the storage account of the registration.
[[ "$(cut -f 1 "$steps_state" | tr '\n' ' ')" == 'resource_group ' && "$(azure_calls steps)" != *'group create'* && "$(azure_calls steps)" == 'storage account show;storage blob upload;disk create;vm create;'* ]]
run_azure steps teardown "$steps_state" 2> /dev/null
[[ ! -e "$steps_state" ]]
ok "azure: a failed launch, a serial log without evidence and a resource group that cannot be removed leave nothing unrecorded; the steps share one state file"

# --- hardware validation runs: the flow, with stand-ins --------------------------

# tests/hardware/cloud-service.sh and aws-nitro-enclave.sh run for real only
# on a cloud account. Here their flow runs against the stand-in AWS client,
# which also plays the guest, and a stand-in teesta that checks the fixture
# evidence: the levels, the negative cases, the teardown and the result file.
hardware_output="${tmp}/hardware-cvm"
mkdir -p "$hardware_output" "${tmp}/hardware"
cp "${aws_output}/disk.raw" "${aws_output}/services.json" "$hardware_output/"
(cd "$hardware_output" && sha256sum disk.raw services.json > SHA256SUMS)
: > "${hardware_output}/SHA256SUMS.sigstore.json"
: > "${hardware_output}/provenance.sigstore.json"
run_hardware() {
  local name="$1" script="$2"
  shift 2
  mkdir -p "${tmp}/hardware/${name}"
  : > "${tmp}/hardware/${name}/calls"
  PATH="${fixtures}/bin:$PATH" TEESTA="${fixtures}/bin/teesta-stand-in" RESULT_DIR="${tmp}/hardware/${name}/results" \
    AWS_PROFILE=lab AWS_REGION=us-east-2 TEESTA_CLOUD_CONFIRM="${AWS_CONFIRM-aws:lab:us-east-2}" \
    TEESTA_CLOUD_STATE_DIR="${tmp}/hardware/${name}/state" TEESTA_CLOUD_POLL_SECONDS=0 TEESTA_CLOUD_TIMEOUT=0 \
    FAKE_AWS_LOG="${tmp}/hardware/${name}/calls" FAKE_AWS_DIR="${tmp}/hardware/${name}" FAKE_AWS_GUEST=1 \
    bash "${images_dir}/tests/hardware/${script}" "$@"
}
hardware_result_is() {
  jq -e "$2" "${tmp}/hardware/$1/results/result.json" > /dev/null ||
    { printf 'result of %s is not as expected:\n' "$1" >&2; cat "${tmp}/hardware/$1/results/result.json" >&2; exit 1; }
}

if command -v jq >/dev/null; then
  run_hardware ec2 cloud-service.sh aws-ec2 "$hardware_output" --certificate-identity fixture > "${tmp}/hardware/ec2.log" 2>&1 ||
    { cat "${tmp}/hardware/ec2.log" >&2; exit 1; }
  hardware_result_is ec2 '.levels == {collection: "pass", platform: "pass", image: "pass"} and .service == "aws-ec2" and .evidence == "nitrotpm" and
    .imageLink == "measured" and .environment == "aws" and .rooted == "hardware" and .keyType == "FIXTURE" and
    ([.negativeCases[] | select(.outcome != "rejected")] | length) == 0 and
    ([.negativeCases[].name] | index("replayed-evidence") != null and index("modified-report") != null and index("evidence-presented-for-aws-snp") != null)'
  # The request named the evidence type of the service, and everything was removed.
  grep -q '"tee": "nitrotpm"' <(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))' "${tmp}/hardware/ec2/results/evidence.json")
  [[ "$(cut -d ' ' -f 1,2 "${tmp}/hardware/ec2/calls" | tr '\n' ';')" == *'ec2 terminate-instances;ec2 wait;ec2 delete-security-group;ec2 delete-snapshot;ec2 deregister-image;ec2 delete-snapshot;' ]]
  [[ -z "$(ls "${tmp}/hardware/ec2/state")" ]]

  # A service without an image link stops at the platform level, and an image
  # verdict for it is refused.
  run_hardware snp cloud-service.sh aws-snp "$hardware_output" > "${tmp}/hardware/snp.log" 2>&1 || { cat "${tmp}/hardware/snp.log" >&2; exit 1; }
  hardware_result_is snp '.levels == {collection: "pass", platform: "pass", image: "not-applicable"} and
    ([.negativeCases[] | select(.outcome != "rejected")] | length) == 0 and
    ([.negativeCases[].name] | index("image-verdict-for-a-service-without-an-image-link") != null)'
  [[ ! -e "${tmp}/hardware/snp/results/verdict.json" ]]

  # Without the confirmation nothing is created and the run records a failed collection.
  if AWS_CONFIRM='' run_hardware unconfirmed cloud-service.sh aws-ec2 "$hardware_output" > "${tmp}/hardware/unconfirmed.log" 2>&1; then exit 1; fi
  hardware_result_is unconfirmed '.levels == {collection: "fail", platform: "not-run", image: "not-run"} and .negativeCases == []'
  [[ ! -s "${tmp}/hardware/unconfirmed/calls" ]]
  grep -q 'set TEESTA_CLOUD_CONFIRM=aws:lab:us-east-2 to go ahead' "${tmp}/hardware/unconfirmed.log"
  expect_failure hardware-unknown-service 'the output has no such service' run_hardware bad cloud-service.sh aws-nope "$hardware_output"

  # The same flow for a Google Cloud service, whose script has other variables.
  cp "${gcp_output}/disk.raw.tar.gz" "$hardware_output/"
  (cd "$hardware_output" && sha256sum disk.raw disk.raw.tar.gz services.json > SHA256SUMS)
  run_hardware_gcp() {
    local name="$1"
    GCP_PROJECT=lab-project GCP_ZONE=us-central1-a AWS_CONFIRM="${GCP_CONFIRM-gcp:lab-project:us-central1-a}" \
      FAKE_GCLOUD_LOG="${tmp}/hardware/${name}/calls" FAKE_GCLOUD_DIR="${tmp}/hardware/${name}" FAKE_GCLOUD_GUEST=1 \
      run_hardware "$@"
  }
  run_hardware_gcp gcp-tdx cloud-service.sh gcp-tdx "$hardware_output" > "${tmp}/hardware/gcp-tdx.log" 2>&1 || { cat "${tmp}/hardware/gcp-tdx.log" >&2; exit 1; }
  hardware_result_is gcp-tdx '.levels == {collection: "pass", platform: "pass", image: "not-applicable"} and .service == "gcp-tdx" and
    .evidence == "tdx" and .imageLink == "none" and .environment == "gcp" and
    ([.negativeCases[] | select(.outcome != "rejected")] | length) == 0 and
    ([.negativeCases[].name] | index("image-verdict-for-a-service-without-an-image-link") != null)'
  grep -q '"tee": "tdx"' <(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))' "${tmp}/hardware/gcp-tdx/results/evidence.json")
  [[ "$(awk '{ if ($1 == "compute" || $2 == "buckets") print $1, $2, $3; else print $1, $2 }' "${tmp}/hardware/gcp-tdx/calls" | tr '\n' ';')" == *'compute instances delete;compute images delete;compute images delete;storage rm;' ]]
  [[ -z "$(ls "${tmp}/hardware/gcp-tdx/state")" ]]
  run_hardware_gcp gcp-snp cloud-service.sh gcp-snp "$hardware_output" > "${tmp}/hardware/gcp-snp.log" 2>&1 || { cat "${tmp}/hardware/gcp-snp.log" >&2; exit 1; }
  hardware_result_is gcp-snp '.levels == {collection: "pass", platform: "pass", image: "not-applicable"} and .evidence == "sev-snp" and .environment == "gcp"'
  if GCP_CONFIRM='' run_hardware_gcp gcp-unconfirmed cloud-service.sh gcp-tdx "$hardware_output" > "${tmp}/hardware/gcp-unconfirmed.log" 2>&1; then exit 1; fi
  hardware_result_is gcp-unconfirmed '.levels == {collection: "fail", platform: "not-run", image: "not-run"}'
  [[ ! -s "${tmp}/hardware/gcp-unconfirmed/calls" ]]

  # The same flow for the Azure services. Both issue virtual TPM evidence, so
  # only the hardware inside it tells them apart.
  cp "${azure_output}/disk.vhd" "$hardware_output/"
  (cd "$hardware_output" && sha256sum disk.raw disk.raw.tar.gz disk.vhd services.json > SHA256SUMS)
  run_hardware_azure() {
    local name="$1"
    AZURE_SUBSCRIPTION=lab-subscription AZURE_LOCATION=westeurope AWS_CONFIRM="${AZURE_CONFIRM-azure:lab-subscription:westeurope}" \
      FAKE_AZ_LOG="${tmp}/hardware/${name}/calls" FAKE_AZ_DIR="${tmp}/hardware/${name}" FAKE_AZ_GUEST=1 \
      run_hardware "$@"
  }
  for service in azure-snp azure-tdx; do
    run_hardware_azure "$service" cloud-service.sh "$service" "$hardware_output" --certificate-identity fixture > "${tmp}/hardware/${service}.log" 2>&1 ||
      { cat "${tmp}/hardware/${service}.log" >&2; exit 1; }
    hardware_result_is "$service" '.levels == {collection: "pass", platform: "pass", image: "pass"} and .evidence == "azure-vtpm" and
      .imageLink == "via-vtpm" and .environment == "azure" and ([.negativeCases[] | select(.outcome != "rejected")] | length) == 0'
    [[ "$(sed 's/ --.*//' "${tmp}/hardware/${service}/calls" | tail -n 1)" == 'group delete' && -z "$(ls "${tmp}/hardware/${service}/state")" ]]
  done
  # The image level of an Azure service rests on a paravisor that nothing was compared with; the result says so.
  hardware_result_is azure-snp '.notCompared == ["azure-snp.PARAVISOR"]'
  hardware_result_is azure-tdx '.notCompared == ["azure-tdx.PARAVISOR"]'
  hardware_result_is ec2 '.notCompared == []'
  # The evidence of an SEV-SNP instance does not pass for the TDX service, and the reverse.
  hardware_result_is azure-snp '[.negativeCases[].name] | index("evidence-presented-for-azure-tdx") != null and index("evidence-presented-for-aws-ec2") != null'
  hardware_result_is azure-tdx '[.negativeCases[].name] | index("evidence-presented-for-azure-snp") != null'
  grep -q '"hardware": "tdx"' <(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))' "${tmp}/hardware/azure-tdx/results/evidence.json")
  if AZURE_CONFIRM='' run_hardware_azure azure-unconfirmed cloud-service.sh azure-snp "$hardware_output" > "${tmp}/hardware/azure-unconfirmed.log" 2>&1; then exit 1; fi
  hardware_result_is azure-unconfirmed '.levels == {collection: "fail", platform: "not-run", image: "not-run"}'
  [[ ! -s "${tmp}/hardware/azure-unconfirmed/calls" ]]
  rm "${hardware_output}/provenance.sigstore.json"
  expect_failure hardware-unsigned 'is not signed; the image level needs a signed build' run_hardware bad cloud-service.sh aws-ec2 "$hardware_output"
  ok "hardware: a cloud-service run reaches the levels of its service, checks the rejections, removes its resources and writes a result"

  hardware_nitro="${tmp}/hardware-nitro"
  mkdir -p "$hardware_nitro" "${tmp}/hardware-nitro-other"
  printf 'fixture enclave image\n' > "${hardware_nitro}/enclave.eif"
  (cd "$hardware_nitro" && sha256sum enclave.eif > SHA256SUMS)
  : > "${hardware_nitro}/SHA256SUMS.sigstore.json"
  : > "${hardware_nitro}/provenance.sigstore.json"
  : > "${tmp}/hardware-nitro-other/other-build"
  printf '\177ELF stand-in\n' > "${tmp}/hardware/teesta-linux"
  chmod +x "${tmp}/hardware/teesta-linux"
  TEESTA_LINUX="${tmp}/hardware/teesta-linux" OTHER_BUILD="${tmp}/hardware-nitro-other" \
    run_hardware enclave aws-nitro-enclave.sh "$hardware_nitro" > "${tmp}/hardware/enclave.log" 2>&1 || { cat "${tmp}/hardware/enclave.log" >&2; exit 1; }
  hardware_result_is enclave '.levels == {collection: "pass", platform: "pass", image: "pass"} and .environment == "AWS Nitro Enclaves" and
    ([.negativeCases[] | .name + ":" + .outcome] == ["replayed-evidence:rejected", "modified-document:rejected", "unbound-key-hash:rejected",
      "evidence-of-another-build:rejected", "debug-mode-enclave:rejected"])'
  # Two parent instances, one after the other: the run and the debug-mode run.
  [[ "$(grep -c '^ec2 run-instances' "${tmp}/hardware/enclave/calls")" == 2 && "$(grep -c '^ec2 terminate-instances' "${tmp}/hardware/enclave/calls")" == 2 ]]
  [[ -z "$(ls "${tmp}/hardware/enclave/state")" ]]
  TEESTA_LINUX="${tmp}/hardware/teesta-linux" SKIP_DEBUG=1 run_hardware enclave-no-debug aws-nitro-enclave.sh "$hardware_nitro" > /dev/null 2>&1
  [[ "$(grep -c '^ec2 run-instances' "${tmp}/hardware/enclave-no-debug/calls")" == 1 ]]
  expect_failure hardware-enclave-not-linux 'is not a Linux binary; set TEESTA_LINUX' \
    env TEESTA_LINUX="${fixtures}/bin/teesta-stand-in" bash -c "PATH='${fixtures}/bin':\$PATH TEESTA='${fixtures}/bin/teesta-stand-in' bash '${images_dir}/tests/hardware/aws-nitro-enclave.sh' '${hardware_nitro}'"
  ok "hardware: an enclave run reaches three levels, rejects replayed, modified, unbound and debug-mode evidence, and removes both parents"
else
  printf '# hardware: the flow of the validation runs was not checked here: jq is not installed\n'
fi

# --- cca --------------------------------------------------------------------

cca_cache="${tmp}/cca-cache"
mkdir -p "${cca_cache}/out"
for file in flash.bin Image lkvm; do
  printf 'fixture:%s\n' "$file" > "${cca_cache}/out/${file}"
done
printf 'rmm=fixture://rmm@00a1\nedk2=fixture://edk2@00e1\ntfa=fixture://tfa@0071\n' > "${cca_cache}/out/firmware.stamp"
printf 'linux=fixture://linux@0011 config=2\n' > "${cca_cache}/out/kernel.stamp"
printf 'dtc=fixture://dtc@00d1\nkvmtool=fixture://kvmtool@0061\n' > "${cca_cache}/out/kvmtool.stamp"
cca_artifacts=flash.bin,Image,host-initrd.cpio.gz,realm-initrd.cpio.gz,realm-cmdline.txt,run-emu.sh
cca_pins=(
  RMM_REPO=fixture://rmm RMM_COMMIT=00a1 EDK2_REPO=fixture://edk2 EDK2_COMMIT=00e1
  TFA_REPO=fixture://tfa TFA_COMMIT=0071 LINUX_REPO=fixture://linux LINUX_COMMIT=0011
  DTC_REPO=fixture://dtc DTC_COMMIT=00d1 KVMTOOL_REPO=fixture://kvmtool KVMTOOL_COMMIT=0061
)

run_guest cca cca-emu "${tmp}/output/cca-tool" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" GUEST_TOOL="${tmp}/teesta-linux-arm64" GUEST_TOOL_REF=teesta-linux-arm64 \
  > "${tmp}/cca-tool.log"
check_output "${tmp}/output/cca-tool" cca-emu cca "$cca_artifacts" RIM
initrd_list "${tmp}/output/cca-tool/realm-initrd.cpio.gz" | grep -qx 'teesta/teesta'
gzip -dc "${tmp}/output/cca-tool/realm-initrd.cpio.gz" | (mkdir -p "${tmp}/cca-tool-initrd" && cd "${tmp}/cca-tool-initrd" && cpio -i --quiet init)
grep -q '^/teesta/teesta attest evidence --request auto ' "${tmp}/cca-tool-initrd/init"
grep -q '"guest-tool"' "${tmp}/output/cca-tool/manifest.json"
expect_failure cca-tool-arch 'is not built for aarch64' \
  run_guest cca cca-emu "${tmp}/output/cca-bad-tool" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" GUEST_TOOL="$guest_tool"
ok "cca: the guest tool for aarch64 is packaged into the realm initramfs"

run_guest cca cca-emu "${tmp}/output/cca-emu" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" > "${tmp}/cca.log"
check_output "${tmp}/output/cca-emu" cca-emu cca "$cca_artifacts" RIM
grep -q 'reusing cached firmware' "${tmp}/cca.log"
initrd_list "${tmp}/output/cca-emu/realm-initrd.cpio.gz" > "${tmp}/cca-realm.list"
grep -qx 'payload/run' "${tmp}/cca-realm.list"
grep -qx 'init' "${tmp}/cca-realm.list"
initrd_list "${tmp}/output/cca-emu/host-initrd.cpio.gz" > "${tmp}/cca-host.list"
for file in init bin/lkvm realm/Image realm/initrd.cpio.gz realm/cmdline; do
  grep -qx "$file" "${tmp}/cca-host.list"
done
gzip -dc "${tmp}/output/cca-emu/host-initrd.cpio.gz" |
  (mkdir -p "${tmp}/cca-host" && cd "${tmp}/cca-host" && cpio -i -d --quiet realm/initrd.cpio.gz realm/cmdline)
cmp -s "${tmp}/cca-host/realm/initrd.cpio.gz" "${tmp}/output/cca-emu/realm-initrd.cpio.gz"
[[ "$(<"${tmp}/cca-host/realm/cmdline")" == 'console=hvc0 quiet loglevel=4' ]]
gzip -dc "${tmp}/output/cca-emu/realm-initrd.cpio.gz" | (mkdir -p "${tmp}/cca-realm" && cd "${tmp}/cca-realm" && cpio -i --quiet init)
grep -q 'ip addr add 10.10.0.2/24 dev eth0' "${tmp}/cca-realm/init"
[[ -x "${tmp}/output/cca-emu/run-emu.sh" ]]
ok "cca: realm initramfs nested in the host initramfs with lkvm and the realm kernel"

# A request disk goes from the launcher to the CCA host and on to the realm.
gzip -dc "${tmp}/output/cca-emu/host-initrd.cpio.gz" | (cd "${tmp}/cca-host" && cpio -i --quiet init)
grep -q -F 'head -c 16 "$disk"' "${tmp}/cca-host/init"
grep -q -F '${request:+--disk "${request},ro"}' "${tmp}/cca-host/init"
mkdir -p "${tmp}/cca-run"
cat > "${tmp}/cca-run/qemu" <<'QEMUEOF'
#!/bin/sh
printf '%s\n' "$@"
QEMUEOF
chmod +x "${tmp}/cca-run/qemu"
printf 'TEESTA-REQUEST-1\n' > "${tmp}/cca-run/request.img"
QEMU="${tmp}/cca-run/qemu" CONSOLE_LOG=- REQUEST_DISK="${tmp}/cca-run/request.img" \
  bash "${tmp}/output/cca-emu/run-emu.sh" > "${tmp}/cca-run/with-request.args" 2>/dev/null
grep -qx "file=${tmp}/cca-run/request.img,format=raw,if=none,id=teesta-request,readonly=on" "${tmp}/cca-run/with-request.args"
grep -qx 'virtio-blk-pci,drive=teesta-request' "${tmp}/cca-run/with-request.args"
QEMU="${tmp}/cca-run/qemu" CONSOLE_LOG=- bash "${tmp}/output/cca-emu/run-emu.sh" > "${tmp}/cca-run/without-request.args" 2>/dev/null
! grep -q 'teesta-request' "${tmp}/cca-run/without-request.args"
expect_failure cca-missing-request-disk 'missing request disk' \
  env QEMU="${tmp}/cca-run/qemu" CONSOLE_LOG=- REQUEST_DISK="${tmp}/cca-run/missing.img" bash "${tmp}/output/cca-emu/run-emu.sh"
ok "cca: run-emu.sh attaches a request disk, and the host passes it to the realm read-only"

[[ "$(measurement "${tmp}/output/cca-emu/measurements.json" RIM status)" == not-computed ]]
[[ -n "$(measurement "${tmp}/output/cca-emu/measurements.json" RIM reason)" ]]
[[ "$(measurement "${tmp}/output/cca-emu/measurements.json" realm_initrd_sha256 value)" == \
  "$(sha256sum "${tmp}/output/cca-emu/realm-initrd.cpio.gz" | cut -d ' ' -f 1)" ]]
python3 - "${tmp}/output/cca-emu/manifest.json" <<'PYEOF'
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
  run_guest cca cca-emu "${tmp}/output/cca-bad" dir "${fixtures}/payload/hello" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}" RMM_COMMIT=00a2 PATH="${fake_bin}:${fixtures}/bin:$PATH"
rm -f -- "${fake_bin}/git" "${fake_bin}/cmake"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' > "${tmp}/x86-binary"
chmod +x "${tmp}/x86-binary"
expect_failure cca-wrong-architecture 'is not built for aarch64' \
  run_guest cca cca-emu "${tmp}/output/cca-bad" binary "${tmp}/x86-binary" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}"
expect_failure cca-no-entrypoint 'payload entrypoint /payload/run is missing or not executable' \
  run_guest cca cca-emu "${tmp}/output/cca-bad" dir "${fixtures}/payload/no-entrypoint" "$cca_artifacts" RIM \
  CACHE_DIR="$cca_cache" "${cca_pins[@]}"
[[ ! -e "${tmp}/output/cca-bad/manifest.json" ]]
ok "cca: refused builds leave no manifest"

# --- packer fetch -----------------------------------------------------------

packer_fixture="${tmp}/packer-release"
packer_tools="${tmp}/packer-tools"
mkdir -p "$packer_fixture" "$packer_tools"
packer_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
packer_arch="$(uname -m)"
case "$packer_arch" in
  x86_64|amd64) packer_arch=amd64 ;;
  aarch64|arm64) packer_arch=arm64 ;;
esac
packer_archive="${packer_fixture}/packer_1.16.3_${packer_os}_${packer_arch}.zip"
python3 - "$packer_archive" <<'PYEOF'
import pathlib
import sys
import zipfile

archive = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
    output.writestr(
        "packer",
        "#!/usr/bin/env bash\n"
        "[[ \"${1:-}\" == version ]] || exit 2\n"
        "printf 'Packer v1.16.3\\n'\n",
    )
PYEOF
packer_archive_sha="$(sha256sum "$packer_archive" | cut -d ' ' -f 1)"
packer_binary="${packer_tools}/packer-1.16.3/packer"
PACKER_RELEASES_URL="file://${packer_fixture}" PACKER_SHA256="$packer_archive_sha" \
  bash "${images_dir}/scripts/tools/fetch-packer.sh" 1.16.3 "$packer_binary" >/dev/null
[[ "$("$packer_binary" version)" == 'Packer v1.16.3' ]]
already_installed="$(PACKER_RELEASES_URL=file:///unavailable \
  bash "${images_dir}/scripts/tools/fetch-packer.sh" 1.16.3 "$packer_binary")"
[[ "$already_installed" == *'already available'* ]]
ok "packer fetch: pinned archive installed and reused"

bad_packer_binary="${packer_tools}/packer-bad-checksum/packer"
expect_failure packer-checksum 'Packer archive checksum mismatch' \
  env PACKER_RELEASES_URL="file://${packer_fixture}" PACKER_SHA256="$(printf '0%.0s' {1..64})" \
  bash "${images_dir}/scripts/tools/fetch-packer.sh" 1.16.3 "$bad_packer_binary"
[[ ! -e "$bad_packer_binary" ]]
expect_failure packer-unpinned 'no pinned SHA-256' \
  env PACKER_SHA256= bash "${images_dir}/scripts/tools/fetch-packer.sh" 1.16.4 \
  "${packer_tools}/packer-unpinned/packer"

printf 'images smoke test passed: %d checks\n' "$checks"
