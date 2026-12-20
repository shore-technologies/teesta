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
    key_id = os.environ['TRUSTY_SIGNING_KEY_ID']
    if os.environ['TRUSTY_SIGNING_KIND'] == 'none':
        # An unsigned app: no key ID and no key files reach the build.
        assert 'APPLOADER_SIGN_KEY_ID :=\n' in registration
        assert '_KEY_' + key_id + '_FILE' not in registration
        assert not os.environ['BUILD_SIGNING_KEYS_DIR']
    else:
        keys = pathlib.Path(os.environ['BUILD_SIGNING_KEYS_DIR'])
        assert f'APPLOADER_SIGN_KEY_ID := {key_id}\n' in registration
        assert f"APPLOADER_SIGN_PRIVATE_KEY_{key_id}_FILE := {keys / f'privateKey{key_id}.der'}\n" in registration
        assert f"APPLOADER_SIGN_PUBLIC_KEY_{key_id}_FILE := {keys / f'publicKey{key_id}.der'}\n" in registration
        assert (keys / f'privateKey{key_id}.der').is_file() and (keys / f'publicKey{key_id}.der').is_file()
    names = ('fixture_ta.app', 'fixture_ta.elf')
else:
    raise AssertionError(project)
out = root / 'build-root' / ('build-' + project)
out.mkdir(parents=True, exist_ok=True)
for name in names:
    (out / name).write_bytes(('fixture:' + name).encode())
# The variables that the description of the app gave the build.
(out / 'fixture-env.txt').write_text(''.join(
    f'{name}={value}\n' for name, value in sorted(os.environ.items()) if name.startswith('FIXTURE_')))
