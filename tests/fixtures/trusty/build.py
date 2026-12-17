#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['TRUSTY_SOURCE_DIR'])
project = sys.argv[1]
assert os.environ['FIXTURE_FEATURE'] == 'true'
if project == 'qemu-generic-arm64-test-debug':
    registration = (root / 'trusty/device/arm/generic-arm64/project/generic-arm-inc.mk').read_text()
    assert 'trusty/user/app/fixture_ta' in registration
    assert (root / 'trusty/user/base/lib/extra_crypto/rules.mk').is_file()
    assert (root / 'trusty/user/base/lib/alpha/src/lib.rs').is_file()
    assert (root / 'trusty/user/base/lib/fixture_opt/rules.mk').is_file()
    names = ('lk.bin', 'lk.elf')
elif project == 'generic-arm64':
    registration = (root / 'trusty/device/arm/generic-arm64/project/generic-arm64.mk').read_text()
    assert 'TRUSTY_LOADABLE_USER_TASKS += trusty/user/app/fixture_ta' in registration
    assert 'APPLOADER_SIGN_KEY_ID := 0' in registration
    assert pathlib.Path(os.environ['BUILD_SIGNING_KEYS_DIR'], 'privateKey0.der').is_file()
    names = ('fixture_ta.app', 'fixture_ta.elf')
else:
    raise AssertionError(project)
out = root / 'build-root' / ('build-' + project)
out.mkdir(parents=True, exist_ok=True)
for name in names:
    (out / name).write_bytes(('fixture:' + name).encode())
