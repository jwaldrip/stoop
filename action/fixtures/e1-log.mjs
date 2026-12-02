import {readFileSync} from 'node:fs';
import {safe} from '../src/lib/log.js';

for (const file of process.argv.slice(2)) {
  try {
    console.log(`E1 captured output: ${safe(readFileSync(file, 'utf8'))}`);
  } catch {
    // A command can fail before it creates its captured output.
  }
}
