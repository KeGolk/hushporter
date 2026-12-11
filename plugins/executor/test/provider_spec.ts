import { expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Effect } from "effect";
import type { ProviderItemId } from "@executor-js/sdk/core";

import { gateBase, hushporterPlugin, makeHushporterProvider } from "../src/index";

const ph = "hp_GITHUB_OAUTH_" + "A".repeat(24);
const dir = mkdtempSync(join(tmpdir(), "hp-exec-"));
writeFileSync(join(dir, "manifest.json"), JSON.stringify({ port: 8899, keys: [{ name: "GITHUB_OAUTH", placeholder: ph, hosts: ["api.github.com"] }] }));
const cfg = { gateState: dir };

test("the provider hands Executor the placeholder, never a value, and cannot be written to", async () => {
  const p = makeHushporterProvider(cfg);
  expect(p.writable).toBe(false);
  expect(p.set).toBeUndefined();
  expect(await Effect.runPromise(p.get("GITHUB_OAUTH" as ProviderItemId))).toBe(ph);
  expect(await Effect.runPromise(p.get("NOPE" as ProviderItemId))).toBeNull();
  expect(await Effect.runPromise(p.has!("GITHUB_OAUTH" as ProviderItemId))).toBe(true);
  expect(await Effect.runPromise(p.list!())).toEqual([{ id: "GITHUB_OAUTH", name: "GITHUB_OAUTH", group: "Hushporter gate: api.github.com" }]);
  expect(gateBase("api.github.com", cfg)).toBe("http://127.0.0.1:8899/api.github.com");
});

test("with no gate running there is nothing to resolve", async () => {
  const p = makeHushporterProvider({ gateState: join(dir, "missing") });
  expect(await Effect.runPromise(p.get("GITHUB_OAUTH" as ProviderItemId))).toBeNull();
  expect(await Effect.runPromise(p.list!())).toEqual([]);
});

test("the plugin registers one provider through the real SDK", async () => {
  const plugin = hushporterPlugin(cfg) as unknown as { id: string; credentialProviders?: () => Effect.Effect<readonly unknown[]> };
  expect(plugin.id).toBe("hushporter");
  const providers = await Effect.runPromise(plugin.credentialProviders!());
  expect(providers).toHaveLength(1);
});
