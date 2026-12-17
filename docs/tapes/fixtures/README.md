# Fixtures for the terminal renders

`render.sh` copies `tdx/` to `output/tdx/` in the project directory of every scene. The `record` scene reads these files with `cat`, `head` and `grep`. No scene runs a build.

## tdx

The three record files of a `tdx` build without a payload:

| File | Bytes |
| --- | --- |
| `SHA256SUMS` | 629 |
| `manifest.json` | 2429 |
| `measurements.json` | 2302 |

### Where the files come from

The files are copies of `SHA256SUMS`, `manifest.json` and `measurements.json` from the output directory of a real `tdx` build without a payload. The build ran on linux/amd64 on 2026-12-16, during the development of TEESTA. Its command line and the version of its CLI were not recorded. The image carries a `teesta` binary of that time as the guest tool; the record states its SHA-256 digest and its file name, `teesta`.

What the record states about that build:

- The payload kind is `none`, so the image only runs the guest tool.
- The inputs are `busybox`, `guest-tool`, `module-tsm`, `module-tdx-guest`, `kernel` and `firmware`. The kernel is `vmlinuz-6.8.0-155-generic` of Ubuntu, and the firmware is `OVMF.fd`.
- The tools are `tdx-measure-cli 0.1.0`, `ukify 255` and GNU cpio 2.15.
- `MRTD`, `RTMR1` and `RTMR2` are computed, and `RTMR0` is not computed, with its reason.

The artifacts of the build, `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd` and `launch.json`, are not part of the fixture. `SHA256SUMS` still lists their digests, so `sha256sum --check SHA256SUMS` fails in this directory unless you pass `--ignore-missing`.

The digests of `guest.efi` and `initrd.cpio.gz` and the values of `RTMR1` and `RTMR2` depend on the `teesta` binary that the build packaged. A build with another binary has other values.

### Checks made on the output directory

The following checks were made against the complete output directory of the build:

- `sha256sum --check SHA256SUMS` reported every file as OK.
- The three files of the fixture are byte-identical to the files of that directory.
- The SHA-384 digests of `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt` and `guest.efi` matched the `kernel_sha384`, `initrd_sha384`, `cmdline_sha384` and `uki_sha384` entries of `measurements.json`.
- `vmlinuz` was a Linux x86 boot image, version 6.8.0-155-generic, and `guest.efi` was a PE32+ EFI application.

The `MRTD`, `RTMR1` and `RTMR2` values were not recomputed, and they have not been compared with a quote from TDX hardware.

### What the record scene shows

`record.tape` runs three commands on the fixture:

| Command | What it prints |
| --- | --- |
| `cat output/tdx/SHA256SUMS` | Eight lines: `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json`, `measurements.json` and `manifest.json`. |
| `head -n 13 output/tdx/measurements.json` | The entry of `MRTD`, which is computed with a SHA-384 value, and the entry of `RTMR0`, which is not computed, with its reason. |
| `grep -B 3 -A 2 '"name": "kernel"' output/tdx/manifest.json` | The kernel input with its SHA-256 digest and the reference `vmlinuz-6.8.0-155-generic`. |

### Replace the fixture

Build the target without a payload, check the output, then copy the three record files:

```sh
teesta build tdx
(cd output/tdx && sha256sum --check SHA256SUMS)
cp output/tdx/SHA256SUMS output/tdx/manifest.json output/tdx/measurements.json docs/tapes/fixtures/tdx/
```

Then regenerate the render with `npm run renders -- record` in `docs/`.

Update this file afterwards, and the excerpts that quote values from the fixture: the landing page, the build output reference and the measurements reference. Check that the `head` and `grep` commands in `record.tape` still show the lines that the text alternative of the render on the landing page describes.
