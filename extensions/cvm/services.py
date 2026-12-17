#!/usr/bin/env python3
"""Service profiles of the cvm family.

A service is one way to run the disk image: a provider's confidential VM
offering with the evidence it issues and the registers that tie the image to
that evidence. profiles.json defines them.

  services.py names SERVICES           the selected services, validated
  services.py artifacts SERVICES       the disk artifacts they need
  services.py measurements SERVICES    their measurement names, <service>.<register>
  services.py write SERVICES FILE      services.json of the output
"""
import json
import pathlib
import sys

PROFILES = json.loads((pathlib.Path(__file__).parent / "profiles.json").read_text())


def select(value: str) -> list[str]:
    names = [name for name in value.split(",") if name]
    if not names:
        raise SystemExit("no service is selected; services lists at least one of: " + ", ".join(PROFILES))
    for name in names:
        if name not in PROFILES:
            raise SystemExit(f"unknown service {name!r}; the services are: " + ", ".join(PROFILES))
    if len(set(names)) != len(names):
        raise SystemExit("a service is selected more than once: " + value)
    # The order of profiles.json, whatever the order of the selection.
    return [name for name in PROFILES if name in names]


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    command, names = sys.argv[1], select(sys.argv[2])
    if command == "names":
        print(",".join(names))
    elif command == "artifacts":
        artifacts = []
        for name in names:
            if PROFILES[name]["artifact"] not in artifacts:
                artifacts.append(PROFILES[name]["artifact"])
        print(",".join(artifacts))
    elif command == "measurements":
        print(",".join(f"{name}.{register}" for name in names for register in PROFILES[name]["measurements"]))
    elif command == "write":
        services = {}
        for name in names:
            profile = dict(PROFILES[name])
            profile["measurements"] = [f"{name}.{register}" for register in profile["measurements"]]
            services[name] = profile
        document = {"version": 1, "disk": "disk.raw", "uki": "guest.efi", "services": services}
        pathlib.Path(sys.argv[3]).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
