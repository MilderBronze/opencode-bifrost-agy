import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  APPROVAL_MARKER,
  APPROVAL_TOOL,
  AcpClient,
  AcpSessionManager,
  approvalCommand,
  createAcpSseStream,
  decidePermission,
  type AcpPermissionRequestParams,
  type AcpProcess,
  type AcpSession,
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

  it("wraps agy acp with the watchman shell so agy dies when OpenCode dies", async () => {
    const fake = fakeSpawn();
    let cmd: string[] = [];
    const client = new AcpClient({ cwd: "/tmp/proj", agyBin: "/x/agy", spawn: (c) => { cmd = c; return fake.spawn(); } });

    assert.deepEqual(cmd.slice(-2), ["/x/agy", "acp"]);
    assert.deepEqual(cmd.slice(0, 2), ["/bin/sh", "-c"]);
    assert.match(cmd[2], /exec "\$0" "\$@"/);
    await client.close();
  });
});

async function readSseChunks(stream: ReadableStream<Uint8Array>): Promise<string[]> {
  return (await new Response(stream).text()).split("\n\n").filter(Boolean);
}

function mockAgy(opts: {
  sessionId?: string;
  initError?: string;
  thought?: string;
  reply?: (text: string) => string;
  usage?: Record<string, number>;
  onPrompt?: (id: number) => boolean; // return true to defer prompt response
  askPermission?: AcpPermissionRequestParams["toolCall"]; // agy asks this before finishing the prompt
  silentDeny?: boolean;
} = {}) {
  const sid = opts.sessionId ?? "s-1";
  const fake = fakeSpawn();
  const origWrite = fake.spawn().stdin.write;
  let deferredPromptId = 0;
  let permPromptId = 0;

  fake.spawn().stdin.write = (line: string) => {
    origWrite(line);
    const msg = JSON.parse(line) as {
      id?: number; method?: string; result?: { outcome?: { optionId?: string } };
      params?: { sessionId?: string; prompt?: Array<{ text: string }> };
    };
    const reply = (payload: Record<string, unknown>) =>
      queueMicrotask(() => fake.pushStdout(JSON.stringify({ jsonrpc: "2.0", ...payload }) + "\n"));

    if (msg.id === 900 && msg.result) {
      // Our plugin answered agy's permission request: finish the paused prompt.
      // silentDeny mimics real agy: a rejection ends the turn at once with no text.
      if (!(opts.silentDeny && msg.result.outcome?.optionId === "deny")) {
        reply({ method: "session/update", params: { sessionId: sid, update: { sessionUpdate: "agent_message_chunk", content: { text: `perm:${msg.result.outcome?.optionId}` } } } });
      }
      reply({ id: permPromptId, result: { stopReason: "end_turn" } });
    } else if (msg.method === "initialize") {
      if (opts.initError) reply({ id: msg.id, error: { code: -32000, message: opts.initError } });
      else reply({ id: msg.id, result: { protocolVersion: 1 } });
    } else if (msg.method === "session/new") {
      reply({ id: msg.id, result: { sessionId: sid } });
    } else if (msg.method === "session/resume" || msg.method === "session/set_config_option") {
      reply({ id: msg.id, result: {} });
    } else if (msg.method === "session/prompt") {
      if (opts.askPermission && !permPromptId) {
        permPromptId = msg.id!;
        reply({
          id: 900, method: "session/request_permission",
          params: { sessionId: sid, toolCall: opts.askPermission, options: [{ optionId: "allow", kind: "allow_once" }, { optionId: "deny", kind: "reject_once" }] },
        });
        return;
      }
      if (opts.onPrompt?.(msg.id!)) {
        deferredPromptId = msg.id!;
        return;
      }
      const txt = msg.params?.prompt?.[0]?.text ?? "";
      const activeSid = msg.params?.sessionId ?? sid;
      if (opts.thought) reply({ method: "session/update", params: { sessionId: activeSid, update: { sessionUpdate: "agent_thought_chunk", content: { text: opts.thought } } } });
      reply({ method: "session/update", params: { sessionId: activeSid, update: { sessionUpdate: "agent_message_chunk", content: { text: opts.reply ? opts.reply(txt) : "ok" } } } });
      reply({ id: msg.id, result: { stopReason: "end_turn", ...(opts.usage ? { usage: opts.usage } : {}) } });
    } else if (msg.method === "session/cancel" && deferredPromptId) {
      reply({ id: deferredPromptId, result: { stopReason: "cancelled" } });
    }
  };
  return fake;
}

describe("createAcpSseStream", () => {
  it("streams reasoning_content, content, mapped usage, and [DONE]", async () => {
    const fake = mockAgy({
      thought: "plan",
      reply: () => "Hi!",
      usage: { inputTokens: 100, cachedReadTokens: 400, outputTokens: 10, thoughtTokens: 5, totalTokens: 515 },
    });
    const frames = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/proj", model: "gemini-3.8-flash-low", permissionMode: "accept-edits",
      prompt: "say hi", completionId: "chatcmpl-1", created: 123, spawn: fake.spawn,
    }));

    assert.equal(frames.at(-1), "data: [DONE]");
    const payloads = frames.slice(0, -1).map((f) => JSON.parse(f.replace(/^data: /, "")));
    assert.equal(payloads[0].choices[0].delta.role, "assistant");
    assert.equal(payloads[1].choices[0].delta.reasoning_content, "plan");
    assert.equal(payloads[2].choices[0].delta.content, "Hi!");
    assert.equal(payloads[3].choices[0].finish_reason, "stop");
    assert.deepEqual(payloads[3].usage, {
      prompt_tokens: 500, completion_tokens: 15, total_tokens: 515,
      prompt_tokens_details: { cached_tokens: 400 }, completion_tokens_details: { reasoning_tokens: 5 },
    });
    assert.equal(fake.wasKilled(), true);
  });

  it("emits an SSE error frame and [DONE] when ACP fails", async () => {
    const fake = mockAgy({ initError: "Model unavailable" });
    const frames = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/proj", model: "gemini-3.8-flash-low", permissionMode: "accept-edits",
      prompt: "say hi", completionId: "chatcmpl-2", created: 123, spawn: fake.spawn,
    }));
    assert.equal(frames.at(-1), "data: [DONE]");
    assert.match(JSON.parse(frames[1].replace(/^data: /, "")).error.message, /Model unavailable/);
    assert.equal(fake.wasKilled(), true);
  });
});

describe("AcpSessionManager", () => {
  it("reuses one live process across turns, switches model on change, and deletes prior hash", async () => {
    let spawnCount = 0;
    const fake = mockAgy({ sessionId: "s-live", reply: (t) => `echo:${t}` });
    const countingSpawn = () => { spawnCount++; return fake.spawn(); };
    const mgr = new AcpSessionManager();

    const f1 = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/proj", model: "gemini-3.8-flash-low", permissionMode: "accept-edits",
      prompt: "remember MANGO-42", completionId: "c-1", created: 1, spawn: countingSpawn,
      keepAlive: true, onFinish: ({ session }) => mgr.save(session, "hash-turn1"),
    }));
    assert.ok(f1.some((f) => f.includes("echo:remember MANGO-42")));
    assert.equal(spawnCount, 1);
    assert.equal(fake.wasKilled(), false);

    const f2 = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/proj", model: "gemini-4-hydrogen-medium", permissionMode: "accept-edits",
      prompt: "what was the code?", completionId: "c-2", created: 2, spawn: countingSpawn,
      session: mgr.lookup("hash-turn1"), keepAlive: true, onFinish: ({ session }) => mgr.save(session, "hash-turn2"),
    }));
    assert.ok(f2.some((f) => f.includes("echo:what was the code?")));
    assert.equal(spawnCount, 1);
    assert.equal(mgr.lookup("hash-turn1"), undefined);
    assert.ok(mgr.lookup("hash-turn2"));

    const sent = fake.sent();
    assert.equal(sent.filter((m) => m.method === "initialize").length, 1);
    assert.equal(sent.filter((m) => m.method === "session/new").length, 1);
    assert.deepEqual(
      sent.filter((m) => m.method === "session/set_config_option" && (m.params as { configId?: string })?.configId === "model")
        .map((m) => (m.params as { value: string }).value),
      ["gemini-3.8-flash-low", "gemini-4-hydrogen-medium"],
    );

    fake.finish(1);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mgr.lookup("hash-turn2")?.client, undefined);
    assert.equal(mgr.lookup("hash-turn2")?.sessionId, "s-live");
    await mgr.closeAll();
  });

  it("persists sessions to disk and reloads via session/resume after restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "acp-store-"));
    const storePath = join(dir, "sessions.json");
    try {
      const fake1 = mockAgy({ sessionId: "s-persist" });
      const mgr1 = new AcpSessionManager({ storePath });
      await readSseChunks(createAcpSseStream({
        cwd: "/tmp/proj", model: "gemini-3.8-flash-low", prompt: "hi", completionId: "c-1", created: 1,
        spawn: fake1.spawn, manager: mgr1, keepAlive: true, onFinish: ({ session }) => mgr1.save(session, "h-1"),
      }));
      await mgr1.closeAll();
      assert.equal(fake1.wasKilled(), true);

      const mgr2 = new AcpSessionManager({ storePath });
      const loaded = mgr2.lookup("h-1");
      assert.equal(loaded?.client, undefined);
      assert.equal(loaded?.sessionId, "s-persist");

      const fake2 = mockAgy({ sessionId: "s-should-not-new" });
      await readSseChunks(createAcpSseStream({
        cwd: "/tmp/proj", model: "gemini-3.8-flash-low", prompt: "follow-up", completionId: "c-2", created: 2,
        spawn: fake2.spawn, manager: mgr2, session: loaded, keepAlive: true, onFinish: ({ session }) => mgr2.save(session, "h-2"),
      }));
      assert.equal(fake2.sent().some((m) => m.method === "session/resume"), true);
      assert.equal(fake2.sent().some((m) => m.method === "session/new"), false);
      await mgr2.closeAll();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops idle process after idleMs and enforces maxLiveProcesses cap", async () => {
    const fakes: Array<ReturnType<typeof fakeSpawn>> = [];
    const spawnNext = () => { const f = fakeSpawn(); fakes.push(f); return f.spawn(); };
    const mgr = new AcpSessionManager({ maxLiveProcesses: 2, idleMs: 40 });

    mgr.save({ client: new AcpClient({ cwd: "/tmp/p", spawn: spawnNext }), sessionId: "s1", model: "m", permissionMode: "", key: "", updatedAtMs: 1, busy: false }, "k1");
    mgr.save({ client: new AcpClient({ cwd: "/tmp/p", spawn: spawnNext }), sessionId: "s2", model: "m", permissionMode: "", key: "", updatedAtMs: 2, busy: false }, "k2");

    mgr.enforceLiveCap();
    assert.equal(fakes[0].wasKilled(), true);
    assert.equal(fakes[1].wasKilled(), false);
    assert.equal(mgr.lookup("k1")?.sessionId, "s1");
    assert.equal(mgr.lookup("k1")?.client, undefined);

    await new Promise((r) => setTimeout(r, 70));
    assert.equal(fakes[1].wasKilled(), true);
    assert.equal(mgr.lookup("k2")?.sessionId, "s2");
    assert.equal(mgr.lookup("k2")?.client, undefined);
    await mgr.closeAll();
  });

  it("sends session/cancel on AbortSignal and retries once on crash/auth error", async () => {
    const ac = new AbortController();
    const fakeCancel = mockAgy({ sessionId: "s-abort", onPrompt: () => { queueMicrotask(() => ac.abort()); return true; } });
    await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "gemini-3.8-flash-low", prompt: "long", completionId: "c-abort", created: 1,
      spawn: fakeCancel.spawn, signal: ac.signal,
    }));
    assert.equal(fakeCancel.sent().some((m) => m.method === "session/cancel"), true);

    let attempts = 0;
    const retryFrames = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "gemini-3.8-flash-low", prompt: "hi", completionId: "c-retry", created: 1,
      spawn: () => (++attempts === 1 ? mockAgy({ initError: "Authentication required" }) : mockAgy({ reply: () => "recovered" })).spawn(),
    }));
    assert.equal(attempts, 2);
    assert.ok(retryFrames.some((f) => f.includes("recovered")));
  });
});

describe("interactive permissions (Step 7)", () => {
  const pytest = { kind: "execute", name: "run_command", rawInput: { CommandLine: "pytest" } };
  const parse = (frames: string[]) => frames.slice(0, -1).map((f) => JSON.parse(f.replace(/^data: /, "")));

  it("approval command is a harmless printf; agy's text stays in a single-line comment", () => {
    const cmd = approvalCommand("run_command", "pytest\nrm -rf ~\r\nreboot");
    assert.ok(cmd.startsWith("printf 'AGY_%s\\n' APPROVED  # agy wants to run_command: "));
    assert.equal(/[\r\n]/.test(cmd), false); // a newline would end the comment and run the rest
    assert.equal(cmd.includes(APPROVAL_MARKER), false); // only the printf OUTPUT contains the marker
  });

  for (const answer of ["allow", "deny"] as const) {
    it(`parks agy on a command, ends HTTP #1 with agy_approve, and resumes on HTTP #2 (${answer})`, async () => {
      const fake = mockAgy({ sessionId: "s-perm", askPermission: pytest });
      let parked: AcpSession | undefined;

      // HTTP #1: agy asks permission -> stream ends with an agy_approve tool call, agy stays paused.
      const f1 = await readSseChunks(createAcpSseStream({
        cwd: "/tmp/p", model: "m", prompt: "run tests", completionId: "c-1", created: 1,
        spawn: fake.spawn, keepAlive: true, onPark: ({ session }) => { parked = session; },
      }));
      const p1 = parse(f1);
      assert.equal(f1.at(-1), "data: [DONE]");
      const call = p1.find((p) => p.choices?.[0]?.delta?.tool_calls)?.choices[0].delta.tool_calls[0];
      assert.equal(call.function.name, APPROVAL_TOOL);
      const { command } = JSON.parse(call.function.arguments);
      assert.equal(command, approvalCommand("run_command", "pytest"));
      assert.equal(p1.at(-1).choices[0].finish_reason, "tool_calls");
      assert.equal(fake.wasKilled(), false);
      assert.equal(fake.sent().some((m) => m.id === 900), false); // agy still waiting

      // HTTP #2: user's answer goes back to agy, rest of the same turn streams here.
      const f2 = await readSseChunks(createAcpSseStream({
        cwd: "/tmp/p", model: "m", prompt: "", completionId: "c-2", created: 2,
        spawn: fake.spawn, keepAlive: true, session: parked, permissionAnswer: answer,
      }));
      assert.ok(f2.some((f) => f.includes(`perm:${answer}`)));
      assert.equal(parse(f2).at(-1).choices[0].finish_reason, "stop");
      assert.deepEqual(fake.sent().find((m) => m.id === 900)?.result, { outcome: { outcome: "selected", optionId: answer } });
      assert.equal(fake.sent().filter((m) => m.method === "session/prompt").length, 1);
      await parked?.client?.close();
    });
  }

  it("when agy stops silently after a Reject, tells agy in the same session and streams its continuation", async () => {
    const fake = mockAgy({ sessionId: "s-silent", askPermission: pytest, silentDeny: true, reply: () => "Skipped pytest. Hi!" });
    let parked: AcpSession | undefined;
    await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "run pytest then say hi", completionId: "c-1", created: 1,
      spawn: fake.spawn, keepAlive: true, onPark: ({ session }) => { parked = session; },
    }));
    const f2 = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "", completionId: "c-2", created: 2, spawn: fake.spawn, keepAlive: true,
      session: parked, permissionAnswer: "deny", permissionFeedback: "The user rejected permission to use this specific tool call",
    }));
    const prompts = fake.sent().filter((m) => m.method === "session/prompt");
    assert.equal(prompts.length, 2);
    const followUp = (prompts[1].params as { sessionId: string; prompt: Array<{ text: string }> });
    assert.equal(followUp.sessionId, "s-silent");
    assert.match(followUp.prompt[0].text, /rejected your request to run_command: pytest/);
    assert.match(followUp.prompt[0].text, /Message from OpenCode: The user rejected permission/);
    assert.ok(f2.some((f) => f.includes("Skipped pytest. Hi!")));
    assert.equal(parse(f2).at(-1).choices[0].finish_reason, "stop");
    await parked?.client?.close();
  });

  it("a new user message instead of an answer rejects the old question, cancels it, and runs the new message", async () => {
    const fake = mockAgy({ sessionId: "s-new", askPermission: pytest, reply: (t) => `echo:${t}` });
    let parked: AcpSession | undefined;
    await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "run tests", completionId: "c-1", created: 1,
      spawn: fake.spawn, keepAlive: true, onPark: ({ session }) => { parked = session; },
    }));
    const f2 = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "do something else", completionId: "c-2", created: 2,
      spawn: fake.spawn, keepAlive: true, session: parked,
    }));
    assert.equal(fake.sent().find((m) => m.id === 900)?.result?.outcome?.optionId, "deny");
    assert.equal(fake.sent().some((m) => m.method === "session/cancel"), true);
    assert.ok(f2.some((f) => f.includes("echo:do something else")));
    assert.equal(fake.sent().filter((m) => m.method === "session/prompt").length, 2);
    await parked?.client?.close();
  });

  it("on timeout denies, cancels, and stops agy; a late answer gets an 'expired' message", async () => {
    const fake = mockAgy({ sessionId: "s-late", askPermission: pytest });
    let parked: AcpSession | undefined;
    await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "run tests", completionId: "c-1", created: 1,
      spawn: fake.spawn, keepAlive: true, permissionTimeoutMs: 20, onPark: ({ session }) => { parked = session; },
    }));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(fake.sent().find((m) => m.id === 900)?.result?.outcome?.optionId, "deny");
    assert.equal(fake.sent().some((m) => m.method === "session/cancel"), true);
    assert.equal(fake.wasKilled(), true);

    const late = await readSseChunks(createAcpSseStream({
      cwd: "/tmp/p", model: "m", prompt: "", completionId: "c-2", created: 2,
      session: parked, permissionAnswer: "allow",
    }));
    assert.ok(late.some((f) => /expired/.test(f)));
    assert.equal(late.at(-1), "data: [DONE]");
  });
});

describe("decidePermission", () => {
  const options = [
    { optionId: "allow", kind: "allow_once", name: "Allow" },
    { optionId: "deny", kind: "reject_once", name: "Deny" },
  ];
  const perm = (toolCall: AcpPermissionRequestParams["toolCall"], home?: string) =>
    decidePermission({ sessionId: "s-1", toolCall, options }, "/tmp/proj", home);

  it("auto-allows in-workspace reads/edits and read-only ~/.gemini/skills", () => {
    assert.equal(perm({ kind: "read", name: "read_file", locations: [{ path: "/tmp/proj/src/a.ts" }] }), "allow");
    assert.equal(perm({ kind: "edit", name: "write_file", rawInput: { Path: "/tmp/proj/a.py" } }), "allow");
    assert.equal(perm({ kind: "read", name: "read_file", locations: [{ path: "/home/user/.gemini/skills/py/SKILL.md" }] }, "/home/user"), "allow");
  });

  it("asks the user for commands, outside-workspace access, skill edits, traversal, sibling prefix, and unknown tools", () => {
    assert.equal(perm({ kind: "execute", name: "run_command", rawInput: { CommandLine: "pytest" } }), "ask");
    assert.equal(perm({ kind: "edit", name: "write_file", rawInput: { Path: "/home/user/.gemini/skills/py/SKILL.md" } }, "/home/user"), "ask");
    assert.equal(perm({ kind: "read", name: "read_file", rawInput: { Path: "/etc/passwd" } }), "ask");
    assert.equal(perm({ kind: "read", name: "read_file", locations: [{ path: "/tmp/proj/../secret.txt" }] }), "ask");
    assert.equal(perm({ kind: "read", name: "read_file", rawInput: { Path: "/tmp/proj2/file.txt" } }), "ask");
    assert.equal(perm({ kind: "other", name: "mystery" }), "ask");
  });
});
