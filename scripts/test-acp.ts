import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { AcpClient } from "../src/acp.ts";

const cwd = resolve(process.argv[2] || process.cwd());
const model = process.env.ACP_MODEL || "gemini-3.8-flash-low";
const home = homedir();
const localAgy = join(home, ".local", "bin", "agy");
const agyBin = process.env.AGY_BIN || (existsSync(localAgy) ? localAgy : "agy");

const env: Record<string, string> = { ...process.env } as Record<string, string>;
for (const k of ["AGY_USE_BAIC_FETCH_CONFIG", "AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"]) {
  delete env[k];
}
env.AGY_ADC_AUTH = "true";
env.GOOGLE_CLOUD_LOCATION ||= "global";
env.BAICODE_USER_TIER ||= "gcp-ge-plus-tier";
const adcPath = env.GOOGLE_APPLICATION_CREDENTIALS || join(home, ".config", "gcloud", "application_default_credentials.json");
if (!env.GOOGLE_CLOUD_PROJECT && existsSync(adcPath)) {
  try {
    const quotaProject = (JSON.parse(readFileSync(adcPath, "utf-8")) as { quota_project_id?: string }).quota_project_id;
    if (quotaProject) env.GOOGLE_CLOUD_PROJECT = env.GOOGLE_CLOUD_QUOTA_PROJECT ||= quotaProject;
  } catch {}
}

const prompts = [
  "say hi in one line",
  'Create math_utils.py with an add function, run python3 -c "import math_utils; print(math_utils.add(2,3))", then create test_math_utils.py using unittest and run python3 -m unittest -v.',
];

const client = new AcpClient({
  cwd,
  agyBin,
  env,
  onStderr: (line) => console.error(`[stderr] ${line}`),
  onUpdate({ update }) {
    const kind = update.sessionUpdate;
    const text = (update.content as { text?: string } | undefined)?.text;
    if (kind === "agent_thought_chunk" && text) process.stdout.write(`[thought] ${text}`);
    else if (kind === "agent_message_chunk" && text) process.stdout.write(text);
    else if (kind === "tool_call" || kind === "tool_call_update") console.log(`\n[${kind}] ${JSON.stringify(update)}`);
  },
  onPermissionRequest(req) {
    const allow = req.options.find((o) => o.kind?.startsWith("allow")) ?? req.options[0];
    if (!allow) throw new Error("No permission options returned");
    console.log(`\n[permission -> ${allow.optionId}] ${req.toolCall.kind ?? ""} ${req.toolCall.name ?? ""} ${JSON.stringify(req.toolCall.rawInput ?? {})}`);
    return allow.optionId;
  },
});

try {
  const init = await client.initialize();
  console.log("initialize:", JSON.stringify(init.agentInfo ?? init));
  const { sessionId } = await client.newSession(cwd);
  console.log("sessionId:", sessionId);
  await client.setConfigOption(sessionId, "mode", "accept-edits");
  await client.setConfigOption(sessionId, "model", model);

  for (const [i, text] of prompts.entries()) {
    console.log(`\n=== Turn ${i + 1}: ${text} ===`);
    const result = await client.prompt(sessionId, text);
    console.log(`\n=== Turn ${i + 1} done ===`, JSON.stringify(result));
  }
} finally {
  await client.close();
}
