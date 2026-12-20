#!/usr/bin/env python3
import hashlib
import json
import pathlib
import sys


def sha256(path):
	return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
	if len(sys.argv) != 7:
		raise SystemExit("Usage: provenance.py ROOT DIST VERSION COMMIT NFPM_VERSION CYCLONEDX_VERSION")

	root, dist = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
	version, commit, nfpm_version, cyclonedx_version = sys.argv[3:]
	subjects = []
	for path in sorted(dist.rglob("*")):
		if not path.is_file() or path.name == "release-provenance.json":
			continue
		subjects.append({"name": path.relative_to(dist).as_posix(), "digest": {"sha256": sha256(path)}})
	if not subjects:
		raise SystemExit("distribution directory contains no files")

	predicate = {
		"buildDefinition": {
			"buildType": "https://teesta.io/buildtypes/release/v1",
			"externalParameters": {
				"version": version,
				"commit": commit,
				"targets": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
				"packageTools": {"nfpm": nfpm_version, "cyclonedx-gomod": cyclonedx_version},
			},
			"resolvedDependencies": [
				{
					"uri": "git+https://github.com/shore-technologies/teesta.git@" + commit,
					"digest": {"gitCommit": commit},
				},
				{"uri": "file:go.mod", "digest": {"sha256": sha256(root / "go.mod")}},
				{"uri": "file:go.sum", "digest": {"sha256": sha256(root / "go.sum")}},
			],
		},
		"runDetails": {
			"builder": {"id": "https://github.com/shore-technologies/teesta"},
			"metadata": {"invocationId": commit},
		},
	}
	statement = {
		"_type": "https://in-toto.io/Statement/v1",
		"subject": subjects,
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": predicate,
	}
	output = dist / "release-provenance.json"
	output.write_text(json.dumps(statement, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
	main()