import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { Effect } from "effect";
import { definePlugin, ProviderKey, type CredentialProvider, type ProviderItemId } from "@executor-js/sdk/core";

// S14: Hushporter as an Executor credential provider. Executor gets the gate's placeholder for a key, never its
// value: point the Executor source's base URL at the gate (http://127.0.0.1:PORT/HOST) and the gate attaches the real
// key in the bound header, for the bound host only, and scrubs it from answers. Read-only: keys are added and changed
// in Hushporter, with Touch ID, never by Executor.

export interface HushporterPluginConfig {
  /** The gate's state folder (default ~/.local/state/hushporter/gate, or $HUSHPORTER_GATE_STATE). */
  readonly gateState?: string;
}

interface GateKey { readonly name: string; readonly placeholder: string; readonly hosts?: readonly string[] }
interface Manifest { readonly port: number; readonly keys: readonly GateKey[] }

const PROVIDER = ProviderKey.make("hushporter");

const stateDir = (c?: HushporterPluginConfig) =>
  c?.gateState ?? process.env.HUSHPORTER_GATE_STATE ?? join(homedir(), ".local/state/hushporter/gate");

/** The running gate's manifest; null when no gate runs. Read every time: the gate's placeholders change per run. */
export const manifest = (c?: HushporterPluginConfig): Manifest | null => {
  try {
    const m = JSON.parse(readFileSync(join(stateDir(c), "manifest.json"), "utf8")) as Manifest
    return typeof m.port === "number" && Array.isArray(m.keys) ? m : null
  } catch {
    return null
  }
}

/** The base URL a source for `host` should use so its calls go through the gate. */
export const gateBase = (host: string, c?: HushporterPluginConfig): string | null => {
  const m = manifest(c)
  return m ? `http://127.0.0.1:${m.port}/${host}` : null
}

export const makeHushporterProvider = (c?: HushporterPluginConfig): CredentialProvider => ({
  key: PROVIDER,
  writable: false,
  get: (id: ProviderItemId) => Effect.sync(() => manifest(c)?.keys.find(k => k.name === id)?.placeholder ?? null),
  has: (id: ProviderItemId) => Effect.sync(() => manifest(c)?.keys.some(k => k.name === id) ?? false),
  list: () => Effect.sync(() => (manifest(c)?.keys ?? []).map(k => ({
    id: k.name as ProviderItemId,
    name: k.name,
    group: k.hosts?.length ? `Hushporter gate: ${k.hosts.join(", ")}` : "Hushporter gate",
  }))),
})

export const hushporterPlugin = definePlugin((options?: HushporterPluginConfig) => ({
  id: "hushporter" as const,
  storage: () => ({}),
  extension: () => ({
    /** Whether a Hushporter gate is running (keys are only usable while one is). */
    get running() { return manifest(options) !== null },
    gateBase: (host: string) => gateBase(host, options),
  }),
  credentialProviders: () => Effect.succeed([makeHushporterProvider(options)] as const),
}))
