import { test } from "node:test";
import assert from "node:assert/strict";
import { compare, assemble, Invalid } from "./core.js";
import { createHash } from "node:crypto";
test("comparison", () => {
  assert(compare("tokens", "1  \n2", "1 2", 0));
  assert(!compare("exact", "1\n", "1", 0));
  assert(compare("lines", "x  \ny\n", "x\ny", 0));
  assert(compare("float", "0.30000001", "0.3", 1e-5));
  for (const x of ["Infinity", "NaN", "0x10", "1e9999", "2 3"])
    assert(!compare("float", x, "16", 0.001));
});
test("contract", async () => {
  const raw = Buffer.from("int f(){return 2;}");
  const j = {
    source: raw.toString("base64"),
    digest: createHash("sha256").update(raw).digest("hex"),
    spec: { editable: ["answer.cpp"], driver: "int main(){}" },
    ext: "cpp",
  };
  assert.equal((await assemble(j))["answer.cpp"], raw.toString());
  j.spec.editable = ["../escape.cpp"];
  await assert.rejects(assemble(j), Invalid);
  j.spec.editable = ["answer.cpp"];
  j.ext = "zip";
  await assert.rejects(assemble(j), Invalid);
});
