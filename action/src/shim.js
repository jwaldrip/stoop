import {runShim} from './lib/shim-core.js';

process.exit(runShim(process.argv.slice(2)));
