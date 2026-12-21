import assert from "node:assert/strict";
import test from "node:test";
import { parsePackageCatalog, parsePackages } from "./src/composables/parsers.ts";

test("catalog keeps explicit flags and never assumes a package name implies a system app", () => {
  const packages = [
    { packageName: "com.android.user", appLabel: "A", isSystem: false },
    { packageName: "org.example.system", appLabel: "B", isSystem: true },
    { packageName: "org.example.old", appLabel: "C" },
  ];
  assert.deepEqual(parsePackageCatalog({ packages }).map(p => p.isSystem), [false, true, null]);
  assert.equal(parsePackages("org.example.legacy")[0].isSystem, null);
  for (const isSystem of ["false", 0, 1, null, {}]) {
    assert.equal(parsePackageCatalog({ packages: [{ ...packages[0], isSystem }] }), null);
  }
});
