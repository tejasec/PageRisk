import { build } from 'esbuild';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, posix, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, deflateSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const srcExt = resolve(rootDir, 'src/extension');
const distExt = resolve(rootDir, 'dist/extension');
const distSandbox = resolve(rootDir, 'dist/sandbox');
const iconsDir = resolve(distExt, 'icons');

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  const combined = Buffer.concat([typeBuf, data]);
  crcBuf.writeUInt32BE(crc32(combined), 0);
  return Buffer.concat([lenBuf, combined, crcBuf]);
}

function createShieldPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0;
    const ny = (y + 0.5) / size;
    for (let x = 0; x < size; x += 1) {
      const nx = (x + 0.5) / size;
      const dx = Math.abs(nx - 0.5) * 2;
      const inTop = ny >= 0.12 && ny <= 0.52 && dx <= 0.72;
      const inBottom = ny > 0.52 && ny <= 0.88 && dx <= 0.72 * (1 - (ny - 0.52) / 0.42);
      const inShield = inTop || inBottom;
      const isBorder =
        inShield &&
        ((ny < 0.18 ||
          (ny <= 0.52 && dx > 0.62) ||
          (ny > 0.52 && dx > 0.62 * (1 - (ny - 0.52) / 0.42))) ||
          ny > 0.82);

      const px = rowStart + 1 + x * 4;
      if (!inShield) {
        raw[px] = 0;
        raw[px + 1] = 0;
        raw[px + 2] = 0;
        raw[px + 3] = 0;
      } else if (isBorder) {
        raw[px] = 96;
        raw[px + 1] = 165;
        raw[px + 2] = 250;
        raw[px + 3] = 255;
      } else {
        raw[px] = 29;
        raw[px + 1] = 78;
        raw[px + 2] = 216;
        raw[px + 3] = 255;
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw)),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function collectFiles(dir, baseDir = dir) {
  const entries = [];
  for (const name of readdirSync(dir).sort()) {
    const fullPath = resolve(dir, name);
    const st = statSync(fullPath);
    if (st.isDirectory()) {
      entries.push(...collectFiles(fullPath, baseDir));
    } else if (st.isFile()) {
      const rel = relative(baseDir, fullPath).split('\\').join('/');
      entries.push({ fullPath, zipPath: posix.normalize(rel) });
    }
  }
  return entries;
}

function createZipBuffer(sourceDir) {
  const files = collectFiles(sourceDir);
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const rawData = readFileSync(file.fullPath);
    const compressed = deflateRawSync(rawData);
    const fileCrc = crc32(rawData);
    const nameBuf = Buffer.from(file.zipPath, 'utf8');

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0, 6); // flags
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0x5421, 12); // mod date
    localHeader.writeUInt32LE(fileCrc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(rawData.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0, 8); // flags
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(0, 12); // mod time
    centralHeader.writeUInt16LE(0x5421, 14); // mod date
    centralHeader.writeUInt32LE(fileCrc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(rawData.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE(0, 38); // external attrs
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirSize = centralParts.reduce((sum, part) => sum + part.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDirSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

rmSync(distExt, { recursive: true, force: true });
mkdirSync(iconsDir, { recursive: true });

await build({
  entryPoints: [
    resolve(srcExt, 'content.ts'),
    resolve(srcExt, 'background.ts'),
    resolve(srcExt, 'popup.ts'),
  ],
  outdir: distExt,
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: ['chrome114'],
  minify: true,
  logLevel: 'info',
});

cpSync(resolve(srcExt, 'manifest.json'), resolve(distExt, 'manifest.json'));
cpSync(resolve(srcExt, 'popup.html'), resolve(distExt, 'popup.html'));
cpSync(resolve(srcExt, 'popup.css'), resolve(distExt, 'popup.css'));

for (const size of [16, 48, 128]) {
  writeFileSync(resolve(iconsDir, `icon${size}.png`), createShieldPng(size));
}

if (!existsSync(distSandbox)) {
  mkdirSync(distSandbox, { recursive: true });
}
const zipPath = resolve(distSandbox, 'pagerisk-extension.zip');
writeFileSync(zipPath, createZipBuffer(distExt));

console.log('PageRisk extension bundle ready at dist/extension/');
console.log(`PageRisk extension zip packaged at ${zipPath}`);
