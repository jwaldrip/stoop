import {gzipSync} from 'node:zlib';

const BLOCK = 512;

function checksum(header) {
  header.fill(0x20, 148, 156);
  const value = header.reduce((sum, byte) => sum + byte, 0);
  header.write(value.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
}

function header(entry, size) {
  const buffer = Buffer.alloc(BLOCK);
  const field = (offset, length, value) => {
    const bytes = Buffer.from(value);
    if (bytes.length > length) throw new Error('fixture field is too long');
    bytes.copy(buffer, offset);
  };
  const octal = (offset, length, value) => field(offset, length, value.toString(8).padStart(length - 1, '0') + '\0');
  field(0, 100, entry.name);
  octal(100, 8, 0o600);
  octal(108, 8, 0);
  octal(116, 8, 0);
  octal(124, 12, entry.headerSize ?? size);
  octal(136, 12, entry.mtime ?? 1700000000);
  field(156, 1, entry.type ?? '0');
  field(257, 6, 'ustar\0');
  field(263, 2, '00');
  entry.changeHeader?.(buffer);
  checksum(buffer);
  entry.afterChecksum?.(buffer);
  return buffer;
}

/** Assemble raw tar blocks, including deliberately inconsistent headers and payloads. */
export function rawTar(entries, trailer = Buffer.alloc(BLOCK * 2)) {
  const parts = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data ?? '');
    parts.push(header(entry, data.length), data, Buffer.alloc((BLOCK - data.length % BLOCK) % BLOCK));
  }
  parts.push(trailer);
  return Buffer.concat(parts);
}
export function gzipTar(entries, trailer) {
  return gzipSync(rawTar(entries, trailer));
}

/** A single uncompressed zstd block, with an explicit window descriptor. */
export function zstdRawFrame(data, windowDescriptor) {
  if (data.length > 131071) throw new Error('fixture size exceeds one raw block');
  const frameHeader = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0, windowDescriptor]);
  const block = Buffer.alloc(3);
  block.writeUIntLE((data.length << 3) | 1, 0, 3);
  return Buffer.concat([frameHeader, block, data]);
}