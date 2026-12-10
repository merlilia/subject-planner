import { copyFile, mkdir, rm } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = process.cwd();
const output = resolve(root, 'dist');
const publicFiles = [
  'index.html',
  'manifest.webmanifest',
  'service-worker.js',
  'app-icon.svg',
  'app-icon-192.png',
  'app-icon-512.png'
];

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await Promise.all(publicFiles.map(file => copyFile(resolve(root, file), resolve(output, file))));
