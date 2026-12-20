// The command that installs TEESTA, as the pages show it. The install script
// installs the latest release unless it is told otherwise, so the pages of
// the canary name the canary: their command installs what they document.
import { stable } from './build.mjs';

const script = 'curl -fsSL https://teesta.io/install.sh';

// The command with further settings of the install script, such as
// "TEESTA_VERIFY=cosign".
export function installCommand(...settings: string[]) {
	const all = [...(stable ? [] : ['TEESTA_VERSION=canary']), ...settings, 'sh'];
	return `${script} | ${all.join(' ')}`;
}

// Whether the pages document the canary.
export const canary = !stable;
