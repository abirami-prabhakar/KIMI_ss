const assert = require("node:assert/strict");
const test = require("node:test");
const lodash = require("lodash");

test("resolved remediation is executable", () => {
  assert.equal(lodash.VERSION, "4.17.21");
  assert.deepEqual(lodash.chunk([1, 2, 3, 4], 2), [[1, 2], [3, 4]]);
});
