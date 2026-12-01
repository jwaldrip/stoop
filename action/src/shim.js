import {runShim, shellExitStatus} from './lib/shim-core.js';

const status = runShim(process.argv.slice(2));
process.exit(shellExitStatus(status, process.env.STOOP_SHIM_BASH === '1'));
