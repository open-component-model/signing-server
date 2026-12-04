// Computes the next release version from the highest release tag (X.Y.Z).
//
//   BUMP=bump-minor  X.(Y+1).0
//   BUMP=bump-patch  X.Y.(Z+1)
//
// Run directly, it reads the tags of the current repository (they must be
// fetched) and writes version and owner (OWNER, lower-cased) to $GITHUB_OUTPUT
// when set, else prints them.
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const releaseTag = /^(\d+)\.(\d+)\.(\d+)$/;

/**
 * @param {string[]} tags all tags of the repository; other tags are ignored
 * @param {string} bump "bump-minor" or "bump-patch"
 * @returns {string} a version above every existing release tag
 */
export function nextVersion(tags, bump) {
  let highest = [0, 0, 0];
  for (const tag of tags) {
    const match = releaseTag.exec(tag);
    if (!match) continue;
    const parts = match.slice(1).map(Number);
    const index = parts.findIndex((part, i) => part !== highest[i]);
    if (index !== -1 && parts[index] > highest[index]) highest = parts;
  }
  const [major, minor, patch] = highest;
  switch (bump) {
    case "bump-minor":
      return `${major}.${minor + 1}.0`;
    case "bump-patch":
      return `${major}.${minor}.${patch + 1}`;
    default:
      throw new Error(`BUMP must be bump-minor or bump-patch, got '${bump}'`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const tags = execFileSync("git", ["tag", "--list"], { encoding: "utf8" }).split("\n");
  const version = nextVersion(tags, process.env.BUMP ?? "");
  const owner = (process.env.OWNER ?? "").toLowerCase();
  const outputs = `version=${version}\nowner=${owner}\n`;
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, outputs);
    console.error(`Version ${version}`);
  } else {
    process.stdout.write(outputs);
  }
}
