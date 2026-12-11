import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "./index.mjs";

test("LeastProof /go/* preserves customer_email, discount_code, utm_* and ?s= on Polar only with Referrer-Policy no-referrer", async () => {
  const res = await worker.fetch(
    new Request("https://leastproof.oriancy.com/go/team?customer_email=CLOUD@ACME.IO&discount_code=founding&s=aws_blog&utm_campaign=iam"),
    { ASSETS: { fetch: async () => new Response("ok") } }
  );
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer");
  const loc = new URL(res.headers.get("Location"));
  assert.equal(loc.hostname, "buy.polar.sh");
  assert.equal(loc.searchParams.get("customer_email"), "cloud@acme.io");
  assert.equal(loc.searchParams.get("discount_code"), "FOUNDING");
  assert.equal(loc.searchParams.get("utm_source"), "aws_blog");
  assert.equal(loc.searchParams.get("utm_campaign"), "iam");

  const gh = await worker.fetch(
    new Request("https://leastproof.oriancy.com/go/github?customer_email=cloud@acme.io&s=test"),
    { ASSETS: { fetch: async () => new Response("ok") } }
  );
  assert.equal(gh.status, 302);
  assert.equal(gh.headers.get("Location"), "https://github.com/oriancy/leastproof");
});
