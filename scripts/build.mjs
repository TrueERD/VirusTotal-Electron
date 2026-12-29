import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { packager } from '@electron/packager';
import { flipFuses, FuseVersion, FuseV1Options as Fuse, FuseState, getCurrentFuseWire } from '@electron/fuses';
import { Resvg } from '@resvg/resvg-js';
import { zipSync } from 'fflate';

const root = fileURLToPath(new URL('../', import.meta.url));
const out = path.join(root, 'dist');
const pkg = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
const name = 'VirusTotal-Desktop';
const icon = path.join(out, 'desktop.ico');
await mkdir(out, { recursive: true });

// Windows ICO directory followed by one PNG resource per display size.
const svg = await readFile(new URL('icon.svg', import.meta.url));
const sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
const header = Buffer.alloc(6 + sizes.length * 16);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(sizes.length, 4);
let offset = header.length;
const images = sizes.map((size, i) => {
  const png = new Resvg(svg, { fitTo: { mode: 'width', value: size } }).render().asPng();
  const entry = 6 + 16 * i;
  header[entry] = header[entry + 1] = size % 256;
  header.writeUInt16LE(1, entry + 4);
  header.writeUInt16LE(32, entry + 6);
  header.writeUInt32LE(png.length, entry + 8);
  header.writeUInt32LE(offset, entry + 12);
  offset += png.length;
  return png;
});
await writeFile(icon, Buffer.concat([header, ...images]));

const [folder] = await packager({
  dir: root, out, icon, name: pkg.productName, executableName: name,
  platform: 'win32', arch: 'x64', electronVersion: pkg.devDependencies.electron,
  appVersion: pkg.version, win32metadata: { CompanyName: pkg.author },
  asar: true, prune: false, overwrite: true,
  ignore: /^\/(?!src(?:\/|$)|package\.json$)/
});

const exe = path.join(folder, name + '.exe');
const settings = {
  [Fuse.RunAsNode]: false,
  [Fuse.EnableNodeOptionsEnvironmentVariable]: false,
  [Fuse.EnableNodeCliInspectArguments]: false,
  [Fuse.OnlyLoadAppFromAsar]: true,
  [Fuse.EnableEmbeddedAsarIntegrityValidation]: true,
  [Fuse.GrantFileProtocolExtraPrivileges]: false,
  [Fuse.EnableCookieEncryption]: true
};
await flipFuses(exe, { version: FuseVersion.V1, ...settings });
const actual = await getCurrentFuseWire(exe);
for (const [key, enabled] of Object.entries(settings)) {
  if (actual[key] !== (enabled ? FuseState.ENABLE : FuseState.DISABLE)) {
    throw new Error('Electron fuse mismatch: ' + key);
  }
}

const files = {};
for (const relative of (await readdir(folder, { recursive: true })).sort()) {
  const file = path.join(folder, relative);
  if ((await stat(file)).isFile()) {
    files[name + '/' + relative.split(path.sep).join('/')] = await readFile(file);
  }
}
const archive = zipSync(files, { level: 6, mtime: new Date(2000, 0, 1) });
const filename = name + '-' + pkg.version + '-win-x64.zip';
await writeFile(path.join(out, filename), archive);
console.log(filename, 'SHA-256', createHash('sha256').update(archive).digest('hex'));
