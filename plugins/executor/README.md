# Hushporter for Executor (S14)

An [Executor](https://executor.sh) credential provider that never hands Executor a key. Executor resolves a secret
to the running Hushporter gate's placeholder; the gate swaps it for the real value in the bound header, for the
bound host only, and scrubs the value from answers. Executor's process, logs and database never hold the value.

## Use

1. Start the gate with the keys Executor should use: `hushporter gate GITHUB_OAUTH OPENAI_API_KEY` (Touch ID).
2. Add the plugin next to Executor's own:

   ```ts
   import { createExecutor } from "@executor-js/sdk";
   import { hushporterPlugin } from "@hushporter/executor-plugin";

   const executor = await createExecutor({ plugins: [hushporterPlugin()] as const });
   ```

3. In the Executor source (OpenAPI, GraphQL), reference the key by its Hushporter name with the `hushporter`
   provider, and set the source's base URL to the gate route for its host:
   `executor.hushporter.gateBase("api.github.com")` gives `http://127.0.0.1:PORT/api.github.com`.

A call that goes straight to the host instead of the gate carries only the placeholder, which the host rejects.

## Notes

- Read-only: keys are added, changed and removed in Hushporter, with Touch ID, not from Executor.
- Placeholders change every gate run; the provider reads the gate's manifest on each lookup.
- Tested with `@executor-js/sdk` 1.6.11 and `effect` 4.0.0-beta.59 (`test/provider_spec.ts`, run with bun after
  installing those two packages), and live against the gate: the placeholder from the provider, sent to the gate
  route, came back as GitHub's 200 for the signed-in user.
