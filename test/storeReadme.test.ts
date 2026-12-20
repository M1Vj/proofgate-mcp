import { expect, test } from "bun:test";

const OFF_PLATFORM = /worker|workers\.dev|x402|usdc|rapidapi|api[_ ]?key|payto|payment_mode|402|smithery|ghcr/i;

test("Apify Store README stays free of off-platform payment and hosting references", async () => {
  const readme = await Bun.file(new URL("../apps/apify-actor/.actor/README.md", import.meta.url)).text();
  expect(readme.match(OFF_PLATFORM)).toBeNull();
});

test("both Actor manifests serve the Store README", async () => {
  const manifests = [
    [".actor/actor.json", "../apps/apify-actor/.actor/README.md"],
    ["apps/apify-actor/.actor/actor.json", "./README.md"],
  ] as const;
  for (const [manifest, readme] of manifests) {
    const actor = (await Bun.file(new URL(`../${manifest}`, import.meta.url)).json()) as { readme?: string };
    expect(actor.readme).toBe(readme);
  }
});
