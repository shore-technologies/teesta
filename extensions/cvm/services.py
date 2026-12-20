#!/usr/bin/env python3
"""Profiles of the cvm target.

A service is one way to run the disk image: a provider's confidential VM
offering with the evidence it issues and the registers that tie the image to
that evidence. profiles.json defines them. It also defines the profiles that
are no service ("service": false): such a profile adds an artifact to the
output, and has no entry in services.json and no measurements.

  services.py names PROFILES           the selected profiles, validated
  services.py services PROFILES        the services among them
  services.py artifacts PROFILES       the artifacts they need
  services.py measurements PROFILES    their measurement names, <service>.<register>
  services.py write PROFILES FILE      services.json of the output
"""
import json
import pathlib
import sys

PROFILES = json.loads((pathlib.Path(__file__).parent / "profiles.json").read_text())


def is_service(name: str) -> bool:
    return PROFILES[name].get("service", True)


def select(value: str) -> list[str]:
    names = [name for name in value.split(",") if name]
    if not names:
        raise SystemExit("no profile is selected; profiles lists at least one of: " + ", ".join(PROFILES))
    for name in names:
        if name not in PROFILES:
            raise SystemExit(f"unknown profile {name!r}; the profiles are: " + ", ".join(PROFILES))
    if len(set(names)) != len(names):
        raise SystemExit("a profile is selected more than once: " + value)
    # The order of profiles.json, whatever the order of the selection.
    return [name for name in PROFILES if name in names]


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    command, names = sys.argv[1], select(sys.argv[2])
    selected_services = [name for name in names if is_service(name)]
    if command == "names":
        print(",".join(names))
    elif command == "services":
        print(",".join(selected_services))
    elif command == "artifacts":
        artifacts = []
        for name in names:
            if PROFILES[name]["artifact"] not in artifacts:
                artifacts.append(PROFILES[name]["artifact"])
        print(",".join(artifacts))
    elif command == "measurements":
        print(",".join(f"{name}.{register}" for name in selected_services for register in PROFILES[name]["measurements"]))
    elif command == "write":
        services = {}
        for name in selected_services:
            profile = dict(PROFILES[name])
            profile["measurements"] = [f"{name}.{register}" for register in profile["measurements"]]
            services[name] = profile
        document = {"version": 1, "disk": "disk.raw", "uki": "guest.efi", "services": services}
        pathlib.Path(sys.argv[3]).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
