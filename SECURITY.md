# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Report a vulnerability** option on the repository's **Security** tab, if private vulnerability reporting is enabled. Do not disclose a suspected vulnerability in a public issue or pull request.

The repository owner must enable GitHub private vulnerability reporting for this channel to be available. If it is unavailable, do not post sensitive details publicly; ask the project maintainers through GitHub for a private reporting route.

Reports are most useful when they include the affected component or target, impact, conditions needed to reproduce the issue, and a suggested mitigation. Do not include secrets, private signing keys, or sensitive payloads in a report.

## Scope and security notes

Reports are in scope when they affect this repository's build pipeline, scripts, packaging, target configuration, or documented security properties. This project also uses upstream tools, images, and source projects; identify the affected upstream component when known.

The public NXP development key used by `trusty-imx95` is not suitable for production signing. Targets ending in `-emu` are development tooling and do not provide attestation rooted in real hardware. See the [README](README.md#-targets) for these limitations and each target's details.

There is no stated response-time commitment or bug-bounty program. Maintainers should acknowledge reports and coordinate disclosure with the reporter where possible.