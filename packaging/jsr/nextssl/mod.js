// @ts-self-types="./mod.d.ts"
// NextSSL (Next Superset Security Library) for JavaScript and TypeScript: browser, Node 18+, Deno, Bun, Next.js.
// Every algorithm is one small WebAssembly module (wasm-index.json lists them with their SHA-256); the modules
// ship in the GitHub release archive nextssl-<version>-wasm-algos.tar.gz. Host them next to your app (or read
// them from disk) and load the ones you need.
import { load, NextsslError } from './nextssl.js';
import index from './wasm-index.json' with { type: 'json' };

export { load, NextsslError, index };

const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

/** The index entry of an algorithm id, or undefined. */
export function moduleInfo(id) {
  return index.modules.find((m) => m.id === id);
}

/**
 * Load the module of algorithm `id` from `baseUrl` (a URL or path prefix where the .wasm files of the
 * wasm-algos archive are served), checking its SHA-256 against the index of this package version.
 */
export async function loadAlgorithm(id, baseUrl) {
  const m = moduleInfo(id);
  if (!m) throw new NextsslError(1, `unknown algorithm ${id}`);
  const base = String(baseUrl).endsWith('/') ? String(baseUrl) : String(baseUrl) + '/';
  const res = await fetch(new URL(m.file, base));
  if (!res.ok) throw new NextsslError(11, `${m.file}: HTTP ${res.status}`);
  const bytes = await res.arrayBuffer();
  const got = hex(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  if (got !== m.sha256) throw new NextsslError(9, `${m.file}: SHA-256 ${got}, expected ${m.sha256}`);
  return load(bytes);
}
