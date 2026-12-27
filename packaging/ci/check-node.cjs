// Is this Node.js one that every package in a package-lock.json says it runs on (its engines.node)?
//
//   node packaging/ci/check-node.cjs tests/web/package-lock.json [VERSION]
//
// Exits 0 when it is; 1, naming the packages and the versions they need, when it isn't. npm only warns about this,
// and the front-end test then fails on whatever the old version lacks. Run before npm ci (packaging/check.sh) and
// before the front-end test (tests/test_web.py), so it uses nothing but Node itself, in syntax old versions read.
"use strict";
const lock = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
const have = (process.argv[3] || process.versions.node).split(".").map(Number);

function compare(a, b) {
  for (let i = 0; i < 3; i++) if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
  return 0;
}

// The forms engines.node takes in the lock: "^22.22.2", ">=26.0.0", ">= 4", ">=v12.22.7", "20", "*", with "||". Anything
// else is an error, so that a new form is added here instead of being let through.
function allows(range) {
  return range.split("||").some(function (part) {
    const m = /^\s*(?:\*|(\^|>=|)\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?)\s*$/.exec(part);
    if (!m) throw new Error("engines.node " + JSON.stringify(range) + " isn't a form check-node.cjs reads");
    if (m[2] === undefined) return true;
    const want = [Number(m[2]), Number(m[3] || 0), Number(m[4] || 0)];
    if (m[1] === ">=") return compare(have, want) >= 0;
    if (m[1] === "" && (m[3] !== undefined || m[4] !== undefined))
      throw new Error("engines.node " + JSON.stringify(range) + " isn't a form check-node.cjs reads");
    return have[0] === want[0] && compare(have, want) >= 0;
  });
}

const refuse = [];
Object.keys(lock.packages).forEach(function (path) {
  const p = lock.packages[path], range = p.engines && p.engines.node;
  if (range && !allows(range)) refuse.push(path.replace(/^.*node_modules\//, "") + " " + p.version + " needs " + range);
});
if (refuse.length) {
  console.log("node " + have.join(".") + " isn't a version the front-end test's packages run on: " + refuse.join("; "));
  process.exit(1);
}
