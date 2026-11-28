// Ship the operator console inside the package, so mw.console() can serve it.
const { cpSync, existsSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const src = join(__dirname, '..', '..', '..', '..', 'replay-viewer');
const dest = join(__dirname, '..', 'console');
if (!existsSync(join(src, 'index.html'))) process.exit(0);
rmSync(dest, { recursive: true, force: true });
cpSync(src, dest, { recursive: true, filter: (p) => !/[\\/](test|samples)([\\/]|$)/.test(p) });
