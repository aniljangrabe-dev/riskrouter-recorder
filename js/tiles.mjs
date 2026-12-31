#!/usr/bin/env node
/**
 * tiles: seal a generated image tile by tile, so a lossless crop of it can be matched to what was sealed
 * (pack ai-act, kind ai.content-tiles; docs/crop-provenance.md).
 *
 * A file's digest stops matching the moment the image is cropped. Here the image's pixels, as 8-bit RGBA, are cut
 * into 32 by 32 tiles on a grid from its top-left corner; each tile's SHA-256 is a leaf of an RFC 6962 tree, in row
 * order, and only the root is sealed, with the size of the grid (riskrouter-tiles|1). Later, given a crop, the holder
 * of the original finds where it sits (every alignment of the grid is tried) and writes a crop proof,
 * riskrouter-crop-proof|1: the crop's offset in the original and, for every whole tile of the original inside the
 * crop, its index and inclusion proof. Anyone holding the crop and the proof checks it offline, without the original.
 *
 * What it shows: those tiles of the crop are pixel for pixel tiles of the image sealed. What it does not: anything
 * about the rest of the crop (its edges, cut through tiles), or about a crop that was resized, recompressed (a JPEG
 * re-save changes the pixels), recoloured or rotated, which is not recognised at all. PNG only, 8 bits per channel,
 * not interlaced.
 *
 *   node tiles.mjs record <image.png> --system-ref <ref>       print the ai.content-tiles record
 *   node tiles.mjs prove <original.png> <crop.png> --bundle <bundle.json> --out <proof.json>
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

export const KIND = 'ai.content-tiles';
export const TILES_FORMAT = 'riskrouter-tiles|1';
export const CROP_PROOF_FORMAT = 'riskrouter-crop-proof|1';
export const TILE = 32;
const sha = (b) => crypto.createHash('sha256').update(b).digest();

/** A PNG's pixels as 8-bit RGBA: { width, height, rgba }. Refuses 16-bit and interlaced images. */
export function decodePng(bytes) {
  const b = Buffer.from(bytes);
  if (!b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) throw new Error('not a PNG');
  let ihdr = null, palette = null, trns = null; const idat = [];
  for (let i = 8; i + 12 <= b.length;) {
    const len = b.readUInt32BE(i), type = b.toString('latin1', i + 4, i + 8), data = b.subarray(i + 8, i + 8 + len);
    if (i + 12 + len > b.length) throw new Error('a PNG chunk runs past the end');
    if (type === 'IHDR') ihdr = { width: data.readUInt32BE(0), height: data.readUInt32BE(4), depth: data[8], color: data[9], interlace: data[12] };
    else if (type === 'PLTE') palette = data;
    else if (type === 'tRNS') trns = data;
    else if (type === 'IDAT') idat.push(data);
    else if (type === 'IEND') break;
    i += 12 + len;
  }
  if (!ihdr) throw new Error('a PNG without IHDR');
  const { width, height, depth, color, interlace } = ihdr;
  if (depth !== 8) throw new Error('only 8-bit PNGs are read (re-save it with 8 bits per channel)');
  if (interlace) throw new Error('interlaced PNGs are not read (re-save it without interlacing)');
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[color];
  if (!channels) throw new Error(`PNG colour type ${color} is not one PNG defines`);
  if (color === 3 && !palette) throw new Error('a palette PNG without PLTE');
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  if (raw.length !== height * (stride + 1)) throw new Error('the PNG image data is not the size its header says');
  const px = Buffer.alloc(height * stride);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const out = px.subarray(y * stride, (y + 1) * stride);
    const prev = y ? px.subarray((y - 1) * stride, y * stride) : Buffer.alloc(stride);
    for (let x = 0; x < stride; x++) {
      const a = x >= channels ? out[x - channels] : 0, up = prev[x], c = x >= channels ? prev[x - channels] : 0;
      let v = line[x];
      if (f === 1) v += a; else if (f === 2) v += up; else if (f === 3) v += (a + up) >> 1;
      else if (f === 4) { const p = a + up - c, pa = Math.abs(p - a), pb = Math.abs(p - up), pc = Math.abs(p - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? up : c; }
      else if (f !== 0) throw new Error(`PNG filter ${f} is not one PNG defines`);
      out[x] = v & 255;
    }
  }
  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const s = px.subarray(i * channels, i * channels + channels), o = i * 4;
    if (color === 0) { rgba[o] = rgba[o + 1] = rgba[o + 2] = s[0]; rgba[o + 3] = trns && trns.length >= 2 && trns.readUInt16BE(0) === s[0] ? 0 : 255; }
    else if (color === 2) { rgba[o] = s[0]; rgba[o + 1] = s[1]; rgba[o + 2] = s[2]; rgba[o + 3] = trns && trns.length >= 6 && trns.readUInt16BE(0) === s[0] && trns.readUInt16BE(2) === s[1] && trns.readUInt16BE(4) === s[2] ? 0 : 255; }
    else if (color === 3) { const k = s[0]; if (k * 3 + 2 >= palette.length) throw new Error('a palette index past the palette'); rgba[o] = palette[k * 3]; rgba[o + 1] = palette[k * 3 + 1]; rgba[o + 2] = palette[k * 3 + 2]; rgba[o + 3] = trns && k < trns.length ? trns[k] : 255; }
    else if (color === 4) { rgba[o] = rgba[o + 1] = rgba[o + 2] = s[0]; rgba[o + 3] = s[1]; }
    else { rgba[o] = s[0]; rgba[o + 1] = s[1]; rgba[o + 2] = s[2]; rgba[o + 3] = s[3]; }
  }
  return { width, height, rgba };
}

/** SHA-256 of the tile whose top-left pixel is (x, y): its RGBA bytes, row by row. */
export function tileDigest(img, x, y, t = TILE) {
  const h = crypto.createHash('sha256');
  for (let r = 0; r < t; r++) h.update(img.rgba.subarray(((y + r) * img.width + x) * 4, ((y + r) * img.width + x + t) * 4));
  return h.digest();
}

/** The whole tiles of an image on its own grid, in row order: { cols, rows, digests }. */
export function tileDigests(img, t = TILE) {
  const cols = Math.floor(img.width / t), rows = Math.floor(img.height / t);
  const digests = [];
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) digests.push(tileDigest(img, c * t, r * t, t));
  return { cols, rows, digests };
}

/* RFC 6962 over leaf hashes of the tile digests. */
const leaf = (d) => sha(Buffer.concat([Buffer.from([0]), d]));
const node = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function root(leaves) { if (leaves.length === 1) return leaves[0]; const k = split(leaves.length); return node(root(leaves.slice(0, k)), root(leaves.slice(k))); }
function path(i, leaves) {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return i < k ? [...path(i, leaves.slice(0, k)), root(leaves.slice(k))] : [...path(i - k, leaves.slice(k)), root(leaves.slice(0, k))];
}

/** The ai.content-tiles record of an image file (a PNG). */
export function tilesRecord({ bytes, systemRef, recordId, generatedAt = new Date(), tileSize = TILE }) {
  if (!systemRef) throw new Error('systemRef is required');
  const img = decodePng(bytes);
  const { cols, rows, digests } = tileDigests(img, tileSize);
  if (!digests.length) throw new Error(`the image is smaller than one ${tileSize} by ${tileSize} tile`);
  const fileDigest = sha(Buffer.from(bytes)).toString('hex');
  return {
    pack: 'ai-act', pack_version: 1, kind: KIND, record_id: recordId || `tiles-${fileDigest.slice(0, 16)}`,
    system_ref: systemRef, content_digest: fileDigest, image_width: img.width, image_height: img.height, tile_size: tileSize,
    tile_cols: cols, tile_rows: rows, tiles_root: root(digests.map(leaf)).toString('hex'),
    generated_at: new Date(generatedAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
  };
}

/**
 * Where a crop sits in the original: every alignment of the original's grid in the crop is tried, and the one under
 * which most of the crop's tiles are tiles of the original wins. Returns { offset_x, offset_y, matches: [index] } or null.
 */
export function findCrop(original, crop, t = TILE) {
  const { cols, digests } = tileDigests(original, t);
  const where = new Map(digests.map((d, i) => [d.toString('hex'), i]));
  let best = null;
  for (let ay = 0; ay < t; ay++) for (let ax = 0; ax < t; ax++) {
    const votes = new Map();
    for (let y = ay; y + t <= crop.height; y += t) for (let x = ax; x + t <= crop.width; x += t) {
      const i = where.get(tileDigest(crop, x, y, t).toString('hex'));
      if (i === undefined) continue;
      const ox = (i % cols) * t - x, oy = Math.floor(i / cols) * t - y;
      const k = `${ox},${oy}`;
      votes.set(k, [...(votes.get(k) || []), i]);
    }
    for (const [k, list] of votes) if (!best || list.length > best.matches.length) { const [ox, oy] = k.split(',').map(Number); best = { offset_x: ox, offset_y: oy, matches: list }; }
  }
  return best;
}

/** A crop proof: the sealed record's bundle, where the crop sits, and each matching tile with its inclusion proof. */
export function cropProof({ original, crop, bundle, t = TILE }) {
  const o = decodePng(original), c = decodePng(crop);
  const found = findCrop(o, c, t);
  if (!found) throw new Error('no tile of the crop is a tile of the original: not a lossless crop of it (resized, recompressed or recoloured?)');
  const leaves = tileDigests(o, t).digests.map(leaf);
  return {
    format: CROP_PROOF_FORMAT, bundle,
    crop: { offset_x: found.offset_x, offset_y: found.offset_y, width: c.width, height: c.height, file_digest: sha(Buffer.from(crop)).toString('hex') },
    tiles: found.matches.sort((a, b) => a - b).map((index) => ({ index, proof: path(index, leaves).map((h) => h.toString('hex')) }))
  };
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const [cmd, ...argv] = process.argv.slice(2);
  const opt = (n) => { const i = argv.indexOf(n); return i === -1 ? undefined : argv[i + 1]; };
  const files = argv.filter((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--')));
  try {
    if (cmd === 'record' && files.length === 1) {
      console.log(JSON.stringify(tilesRecord({ bytes: fs.readFileSync(files[0]), systemRef: opt('--system-ref') }), null, 2));
    } else if (cmd === 'prove' && files.length === 2 && opt('--bundle') && opt('--out')) {
      if (fs.existsSync(opt('--out'))) throw new Error(`${opt('--out')} exists; a proof is never overwritten`);
      const p = cropProof({ original: fs.readFileSync(files[0]), crop: fs.readFileSync(files[1]), bundle: JSON.parse(fs.readFileSync(opt('--bundle'), 'utf8')) });
      fs.writeFileSync(opt('--out'), JSON.stringify(p, null, 2) + '\n', { flag: 'wx' });
      console.log(`${p.tiles.length} tile(s) of the crop are tiles of the original, at offset (${p.crop.offset_x}, ${p.crop.offset_y}); ${opt('--out')}`);
    } else {
      console.error('usage: node tiles.mjs record <image.png> --system-ref REF | prove <original.png> <crop.png> --bundle <bundle.json> --out <proof.json>');
      process.exit(2);
    }
  } catch (e) { console.error(`FAIL  ${e.message}`); process.exit(1); }
}
