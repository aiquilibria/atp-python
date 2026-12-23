// The page's own check (the vendored verify.js, checkTurn) of one turn's records as a
// Construct served them, against commits as the Exchange's public read serves them.
// Usage: node _verify_turn.mjs <verify.js> <case.json>, where case.json is
// {"item": <the turn as the view shows it>, "records": <the records' JSON text>,
//  "commits": {"<system_id>/<task_id>": <the commit's JSON text>}}.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [verifyPath, casePath] = process.argv.slice(2);
const { parseJSON, checkTurn, Pending } = await import(pathToFileURL(verifyPath).href);
const c = JSON.parse(readFileSync(casePath, 'utf8'));
const commitOf = async (systemId, taskId) => {
  const text = c.commits[systemId + '/' + taskId];
  if (!text) throw new Pending('not committed yet');
  return parseJSON(text);
};
const result = await checkTurn(c.item, parseJSON(c.records), commitOf);
process.stdout.write(JSON.stringify(result));
