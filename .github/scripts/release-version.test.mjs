import assert from "node:assert/strict";
import { test } from "node:test";
import { nextVersion } from "./release-version.mjs";

test("starts at 0.1.0 or 0.0.1 without release tags", () => {
  assert.equal(nextVersion([], "bump-minor"), "0.1.0");
  assert.equal(nextVersion([], "bump-patch"), "0.0.1");
});

test("bumps the highest tag of this repository", () => {
  const tags = ["0.1.0", "0.2.0", "0.3.0", "0.4.0", "0.4.1"];
  assert.equal(nextVersion(tags, "bump-patch"), "0.4.2");
  assert.equal(nextVersion(tags, "bump-minor"), "0.5.0");
});

test("compares numerically and in any order", () => {
  assert.equal(nextVersion(["0.10.0", "0.9.0"], "bump-minor"), "0.11.0");
  assert.equal(nextVersion(["0.9.9", "0.9.10"], "bump-patch"), "0.9.11");
  assert.equal(nextVersion(["1.0.0", "0.99.99"], "bump-patch"), "1.0.1");
  assert.equal(nextVersion(["1.2.3", "1.2.3"], "bump-minor"), "1.3.0");
});

test("ignores tags that are not X.Y.Z", () => {
  const tags = ["0.3.0", "v1.0.0", "0.5.0-rc.1", "1.2", "9.9.9.9", "latest", ""];
  assert.equal(nextVersion(tags, "bump-patch"), "0.3.1");
});

test("rejects an unknown bump", () => {
  assert.throws(() => nextVersion(["0.3.0"], "bump-major"), /BUMP must be/);
  assert.throws(() => nextVersion(["0.3.0"], ""), /BUMP must be/);
});
