import { cp, mkdir, rm } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const output = resolve(root, 'dist');
const assets = [
  'app.js',
  'icon.svg',
  'index.html',
  'manifest.webmanifest',
  'styles.css',
  'sw.js',
];

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await Promise.all(
  assets.map((asset) => cp(resolve(root, asset), resolve(output, asset))),
);
