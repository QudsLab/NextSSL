/** A non-zero return code of a NextSSL call. */
export declare class NextsslError extends Error {
  constructor(code: number, message: string);
  code: number;
}

/** One loaded algorithm module. */
export interface NextsslModule {
  /**
   * Call nextssl_<name> of the C ABI. Arguments follow the C signature: string (or null) for `const char*`,
   * Uint8Array for inputs, number (bigint for u64) for scalars. Outputs are returned in order.
   */
  call(name: string, ...args: unknown[]): Array<Uint8Array | number | bigint>;
  /** The module's algorithm list (parsed nextssl_algorithms_json). */
  info(): { abi_version: number; algorithms: Array<Record<string, unknown>> };
  /** 0 when the module's built-in round trip passed. */
  selftest(): number;
  exports: WebAssembly.Exports;
}

/** Entry of wasm-index.json. */
export interface ModuleEntry {
  id: string;
  file: string;
  bytes: number;
  sha256: string;
  copyleft: boolean;
  [key: string]: unknown;
}

/** wasm-index.json of this package version. */
export declare const index: { modules: ModuleEntry[]; [key: string]: unknown };

/** Instantiate a module from a URL, Response, bytes or WebAssembly.Module. */
export declare function load(source: string | URL | Response | BufferSource | WebAssembly.Module): Promise<NextsslModule>;

/** The index entry of an algorithm id. */
export declare function moduleInfo(id: string): ModuleEntry | undefined;

/** Fetch `<baseUrl>/<file>` for algorithm `id`, check its SHA-256 against the index, and load it. */
export declare function loadAlgorithm(id: string, baseUrl: string | URL): Promise<NextsslModule>;
