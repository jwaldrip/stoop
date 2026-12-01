import {gzipSync, zstdCompressSync} from 'node:zlib';

function header(name, size, type = '0', link = '', mtime = 1700000000) {
  const buffer = Buffer.alloc(512);
  const field = (offset, length, value) => {
    const bytes = Buffer.from(value);
    if (bytes.length > length) throw new Error(`fixture field too long: ${value}`);
    bytes.copy(buffer, offset);
  };
  const octal = (offset, length, value) => field(offset, length, value.toString(8).padStart(length - 1, '0') + '\0');
  field(0, 100, name); octal(100, 8, 0o777); octal(108, 8, 0); octal(116, 8, 0);
  octal(124, 12, size); octal(136, 12, mtime); buffer.fill(32, 148, 156);
  field(156, 1, type); field(157, 100, link); field(257, 6, 'ustar\0'); field(263, 2, '00');
  octal(148, 8, buffer.reduce((sum, byte) => sum + byte, 0));
  return buffer;
}

export function pax(key, value) {
  const content = ` ${key}=${value}\n`;
  let length = Buffer.byteLength(content) + 1;
  while (Buffer.byteLength(String(length) + content) !== length) length = Buffer.byteLength(String(length) + content);
  return `${length}${content}`;
}

export function tarArchive(entries, format = 'gzip') {
  const parts = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data ?? '');
    parts.push(header(entry.name, data.length, entry.type ?? '0', entry.link ?? '', entry.mtime));
    parts.push(data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  parts.push(Buffer.alloc(1024));
  const tar = Buffer.concat(parts);
  return format === 'zstd' ? zstdCompressSync(tar) : gzipSync(tar);
}
