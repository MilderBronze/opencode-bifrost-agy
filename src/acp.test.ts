import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  AcpClient,
  AcpSessionManager,
  createAcpSseStream,
  decidePermission,
  type AcpPermissionRequestParams,
  type AcpProcess,
  type AcpUpdateParams,
} from "./acp.ts";

function fakeSpawn() {
  let outCtrl!: ReadableStreamDefaultController<Uint8Array>;
  let errCtrl!: ReadableStreamDefaultController<Uint8Array>;
  let resolveExit!: (code: number | null) => void;
  const enc = new TextEncoder();
  const written: string[] = [];
  let killed = false;

  const finish = (code: number | null = 0) => {
    try { outCtrl.close(); } catch {}
    try { errCtrl.close(); } catch {}
    resolveExit(code);
  };

  const proc: AcpProcess = {
    stdin: { write: (s) => written.push(s), end: () => {} },
    stdout: new ReadableStream({ start: (c) => { outCtrl = c; } }),
    stderr: new ReadableStream({ start: (c) => { errCtrl = c; } }),
    exited: new Promise((r) => { resolveExit = r; }),
    kill: () => { killed = true; finish(null); },
  };

  return {
    spawn: () => proc,
    pushStdout: (s: string) => outCtrl.enqueue(enc.encode(s)),
    pushStderr: (s: string) => errCtrl.enqueue(enc.encode(s)),
    finish,
    wasKilled: () => killed,
    sent: () => written.join("").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>),
  };
}

describe("AcpClient", () => {
  it("handles chunked lines, multi-line chunks, and out-of-order responses", async () => {
    const fake = fakeSpawn();
    const client = new AcpClient({ cwd: "/tmp/proj", spawn: fake.spawn });

    const p1 = client.request<{ n: number }>("first", { a: 1 });
    const p2 = client.request<{ n: number }>("second", { b: 2 });
    fake.pushStdout('{"jsonrpc":"2.0","id":2,');
    fake.pushStdout('"result":{"n":20}}\n{"jsonrpc":"2.0","id":1,"result":{"n":10}}\n');

    assert.deepEqual(await p2, { n: 20 });
    assert.deepEqual(await p1, { n: 10 });
    await client.close();
  });

  it("rejects on JSON-RPC error responses", async () => {
    const fake = fakeSpawn();
    const client = new AcpClient({ cwd: "/tmp/proj", spawn: fake.spawn });

    const p = client.request("session/new", {});
    fake.pushStdout('{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Authentication required"}}\n');

    await assert.rejects(p, /session\/new.*-32000.*Authentication required/);
    await client.close();
  });

  it("routes session/update and session/request_permission", async () => {
    const fake = fakeSpawn();
    const updates: AcpUpdateParams[] = [];
    const perms: AcpPermissionRequestParams[] = [];

    const client = new AcpClient({
      cwd: "/tmp/proj",
      spawn: fake.spawn,
      onUpdate: (u) => updates.push(u),
      onPermissionRequest: async (req) => { perms.push(req); return "allow"; },
    });

    const p = client.prompt("s-1", "run tests");
    fake.pushStdout(JSON.stringify({
      jsonrpc: "2.0",
      method: "session/update",
      params: { sessionId: "s-1", update: { sessionUpdate: "agent_thought_chunk", content: { text: "thinking" } } },
    }) + "\n");
    fake.pushStdout(JSON.stringify({
      jsonrpc: "2.0",
      id: 99,
      method: "session/request_permission",
      params: {
        sessionId: "s-1",
        toolCall: { kind: "execute", name: "run_command", rawInput: { CommandLine: "pytest" } },
        options: [{ optionId: "allow", kind: "allow_once" }, { optionId: "deny", kind: "reject_once" }],
      },
    }) + "\n");
    await new Promise((r) => setTimeout(r, 10));
    fake.pushStdout('{"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn"}}\n');

    assert.equal((await p).stopReason, "end_turn");
    assert.equal(updates[0].update.sessionUpdate, "agent_thought_chunk");
    assert.equal(perms[0].toolCall.name, "run_command");
    assert.deepEqual(fake.sent()[1], { jsonrpc: "2.0", id: 99, result: { outcome: { outcome: "selected", optionId: "allow" } } });
    await client.close();
  });

  it("replies -32601 to unsupported server requests and forwards stderr", async () => {
    const fake = fakeSpawn();
    const stderr: string[] = [];
    const client = new AcpClient({ cwd: "/tmp/proj", spawn: fake.spawn, onStderr: (l) => stderr.push(l) });

    fake.pushStdout('not-json\n{"jsonrpc":"2.0","id":7,"method":"fs/read_text_file"}\n');
    fake.pushStderr("warn\n");
    await new Promise((r) => setTimeout(r, 10));

    assert.equal((fake.sent()[0].error as { code: number }).code, -32601);
    assert.ok(stderr.some((l) => l.includes("not-json")));
    assert.ok(stderr.some((l) => l.includes("warn")));
    await client.close();
  });

  it("rejects in-flight and subsequent requests after unexpected exit", async () => {
    const fake = fakeSpawn();
    const client = new AcpClient({ cwd: "/tmp/proj", spawn: fake.spawn });

    const pending = client.request("initialize", {});
    fake.finish(1);

    await assert.rejects(pending, /exited.*1/i);
    await assert.rejects(client.request("session/new", {}), /closed|exited/i);
  });

  it("sends ACP lifecycle payloads and kills process on close", async () => {
    const fake = fakeSpawn();
    const client = new AcpClient({ cwd: "/tmp/proj", spawn: fake.spawn });

    const pInit = client.initialize();
    fake.pushStdout('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n');
    await pInit;

    const pNew = client.newSession();
    fake.pushStdout('{"jsonrpc":"2.0","id":2,"result":{"sessionId":"s-42"}}\n');
    await pNew;

    const pCfg = client.setConfigOption("s-42", "model", "gemini-3.8-flash-low");
    fake.pushStdout('{"jsonrpc":"2.0","id":3,"result":{}}\n');
    await pCfg;

    client.notify("session/cancel", { sessionId: "s-42" });

    const sent = fake.sent();
    assert.equal(sent[0].method, "initialize");
    assert.deepEqual(sent[1].params, { cwd: "/tmp/proj", mcpServers: [] });
    assert.deepEqual(sent[2].params, { sessionId: "s-42", configId: "model", value: "gemini-3.8-flash-low" });
    assert.deepEqual(sent[3], { jsonrpc: "2.0", method: "session/cancel", params: { sessionId: "s-42" } });

    await client.close();
    assert.equal(fake.wasKilled(), true);
  });
});

async function readSseChunks(stream: ReadableStream<Uint8Array>): Promise<string[]> {
  const text = await new Response(stream).text();
  return text.split("\n\n").filter(Boolean);
}

describe("createAcpSseStream", () => {
  it("streams reasoning_content, content, mapped usage, and [DONE]", async () => {
    const fake = fakeSpawn();
    const origWrite = fake.spawn().stdin.write;
    fake.spawn().stdin.write = (line: string) => {
      origWrite(line);
      const msg = JSON.parse(line) as { id?: number; method?: string };
      if (msg.method === "initialize") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{"protocolVersion":1}}\n`));
      } else if (msg.method === "session/new") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{"sessionId":"s-1"}}\n`));
      } else if (msg.method === "session/set_config_option") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{}}\n`));
      } else if (msg.method === "session/prompt") {
        queueMicrotask(() => {
          fake.pushStdout(JSON.stringify({
            jsonrpc: "2.0",
            method: "session/update",
            params: { sessionId: "s-1", update: { sessionUpdate: "agent_thought_chunk", content: { text: "plan" } } },
          }) + "\n");
          fake.pushStdout(JSON.stringify({
            jsonrpc: "2.0",
            method: "session/update",
            params: { sessionId: "s-1", update: { sessionUpdate: "agent_message_chunk", content: { text: "Hi!" } } },
          }) + "\n");
          fake.pushStdout(JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              stopReason: "end_turn",
              usage: { inputTokens: 100, cachedReadTokens: 400, outputTokens: 10, thoughtTokens: 5, totalTokens: 515 },
            },
          }) + "\n");
        });
      }
    };

    const stream = createAcpSseStream({
      cwd: "/tmp/proj",
      model: "gemini-3.8-flash-low",
      permissionMode: "accept-edits",
      prompt: "say hi",
      completionId: "chatcmpl-1",
      created: 123,
      spawn: fake.spawn,
    });

    const frames = await readSseChunks(stream);
    assert.equal(frames.at(-1), "data: [DONE]");
    const payloads = frames.slice(0, -1).map((f) => JSON.parse(f.replace(/^data: /, "")));

    assert.equal(payloads[0].choices[0].delta.role, "assistant");
    assert.equal(payloads[1].choices[0].delta.reasoning_content, "plan");
    assert.equal(payloads[2].choices[0].delta.content, "Hi!");
    assert.equal(payloads[3].choices[0].finish_reason, "stop");
    assert.deepEqual(payloads[3].usage, {
      prompt_tokens: 500,
      completion_tokens: 15,
      total_tokens: 515,
      prompt_tokens_details: { cached_tokens: 400 },
      completion_tokens_details: { reasoning_tokens: 5 },
    });
    assert.equal(fake.wasKilled(), true);
  });

  it("emits an SSE error frame and [DONE] when ACP fails", async () => {
    const fake = fakeSpawn();
    const origWrite = fake.spawn().stdin.write;
    fake.spawn().stdin.write = (line: string) => {
      origWrite(line);
      const msg = JSON.parse(line) as { id?: number; method?: string };
      if (msg.method === "initialize") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"error":{"code":-32000,"message":"Auth failed"}}\n`));
      }
    };

    const stream = createAcpSseStream({
      cwd: "/tmp/proj",
      model: "gemini-3.8-flash-low",
      permissionMode: "accept-edits",
      prompt: "say hi",
      completionId: "chatcmpl-2",
      created: 123,
      spawn: fake.spawn,
    });

    const frames = await readSseChunks(stream);
    assert.equal(frames.at(-1), "data: [DONE]");
    const errPayload = JSON.parse(frames[1].replace(/^data: /, ""));
    assert.match(errPayload.error.message, /Auth failed/);
    assert.equal(fake.wasKilled(), true);
  });
});

describe("AcpSessionManager", () => {
  it("reuses one live process across turns, switches model on change, and deletes prior hash", async () => {
    let spawnCount = 0;
    const fake = fakeSpawn();
    const origWrite = fake.spawn().stdin.write;
    fake.spawn().stdin.write = (line: string) => {
      origWrite(line);
      const msg = JSON.parse(line) as { id?: number; method?: string; params?: { prompt?: Array<{ text: string }> } };
      if (msg.method === "initialize") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{"protocolVersion":1}}\n`));
      } else if (msg.method === "session/new") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{"sessionId":"s-live"}}\n`));
      } else if (msg.method === "session/set_config_option") {
        queueMicrotask(() => fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{}}\n`));
      } else if (msg.method === "session/prompt") {
        const txt = msg.params?.prompt?.[0]?.text ?? "";
        queueMicrotask(() => {
          fake.pushStdout(JSON.stringify({
            jsonrpc: "2.0",
            method: "session/update",
            params: { sessionId: "s-live", update: { sessionUpdate: "agent_message_chunk", content: { text: `echo:${txt}` } } },
          }) + "\n");
          fake.pushStdout(`{"jsonrpc":"2.0","id":${msg.id},"result":{"stopReason":"end_turn"}}\n`);
        });
      }
    };

    const countingSpawn = () => {
      spawnCount++;
      return fake.spawn();
    };

    const mgr = new AcpSessionManager();

    // Turn 1 (new session)
    const s1 = createAcpSseStream({
      cwd: "/tmp/proj",
      model: "gemini-3.8-flash-low",
      permissionMode: "accept-edits",
      prompt: "remember MANGO-42",
      completionId: "c-1",
      created: 1,
      spawn: countingSpawn,
      keepAlive: true,
      onFinish: ({ session }) => mgr.save(session, "hash-turn1"),
    });
    const frames1 = await readSseChunks(s1);
    assert.ok(frames1.some((f) => f.includes("echo:remember MANGO-42")));
    assert.equal(spawnCount, 1);
    assert.equal(fake.wasKilled(), false);
    assert.ok(mgr.lookup("hash-turn1"));

    // Turn 2 (reuse live session + switch model)
    const existing = mgr.lookup("hash-turn1");
    const s2 = createAcpSseStream({
      cwd: "/tmp/proj",
      model: "gemini-4-hydrogen-medium",
      permissionMode: "accept-edits",
      prompt: "what was the code?",
      completionId: "c-2",
      created: 2,
      spawn: countingSpawn,
      session: existing,
      keepAlive: true,
      onFinish: ({ session }) => mgr.save(session, "hash-turn2"),
    });
    const frames2 = await readSseChunks(s2);
    assert.ok(frames2.some((f) => f.includes("echo:what was the code?")));
    assert.equal(spawnCount, 1);
    assert.equal(mgr.lookup("hash-turn1"), undefined);
    assert.ok(mgr.lookup("hash-turn2"));

    const sent = fake.sent();
    assert.equal(sent.filter((m) => m.method === "initialize").length, 1);
    assert.equal(sent.filter((m) => m.method === "session/new").length, 1);
    const modelSets = sent.filter(
      (m) => m.method === "session/set_config_option" && (m.params as { configId?: string })?.configId === "model",
    );
    assert.deepEqual(
      modelSets.map((m) => (m.params as { value: string }).value),
      ["gemini-3.8-flash-low", "gemini-4-hydrogen-medium"],
    );

    // Unexpected exit evicts from manager
    fake.finish(1);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mgr.lookup("hash-turn2"), undefined);
    await mgr.closeAll();
  });
});

describe("decidePermission", () => {
  const options = [
    { optionId: "allow", kind: "allow_once", name: "Allow" },
    { optionId: "deny", kind: "reject_once", name: "Deny" },
  ];

  it("allows execute commands and in-workspace reads/edits", () => {
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "execute", name: "run_command", rawInput: { CommandLine: "pytest" } }, options },
        "/tmp/proj",
      ),
      "allow",
    );
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "read", name: "read_file", locations: [{ path: "/tmp/proj/src/a.ts" }] }, options },
        "/tmp/proj",
      ),
      "allow",
    );
    assert.equal(
      decidePermission(
        {
          sessionId: "s-1",
          toolCall: { kind: "read", name: "read_file", locations: [{ path: "/home/user/.gemini/skills/py/SKILL.md" }] },
          options,
        },
        "/tmp/proj",
        "/home/user",
      ),
      "allow",
    );
  });

  it("denies outside-workspace reads, skill edits, traversal, sibling prefix, and unknown kinds", () => {
    assert.equal(
      decidePermission(
        {
          sessionId: "s-1",
          toolCall: { kind: "edit", name: "write_file", rawInput: { Path: "/home/user/.gemini/skills/py/SKILL.md" } },
          options,
        },
        "/tmp/proj",
        "/home/user",
      ),
      "deny",
    );
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "read", name: "read_file", rawInput: { Path: "/etc/passwd" } }, options },
        "/tmp/proj",
      ),
      "deny",
    );
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "read", name: "read_file", locations: [{ path: "/tmp/proj/../secret.txt" }] }, options },
        "/tmp/proj",
      ),
      "deny",
    );
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "read", name: "read_file", rawInput: { Path: "/tmp/proj2/file.txt" } }, options },
        "/tmp/proj",
      ),
      "deny",
    );
    assert.equal(
      decidePermission(
        { sessionId: "s-1", toolCall: { kind: "other", name: "mystery" }, options },
        "/tmp/proj",
      ),
      "deny",
    );
  });
});
