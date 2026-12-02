import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

export interface AcpProcess {
  stdin: { write(data: string): unknown; flush?: () => void; end(): void };
  stdout: ReadableStream<Uint8Array>;
  stderr?: ReadableStream<Uint8Array>;
  kill(): void;
  exited: Promise<number | null>;
}

export interface AcpUpdateParams {
  sessionId: string;
  update: { sessionUpdate: string; [key: string]: unknown };
}

export interface AcpPermissionRequestParams {
  sessionId: string;
  toolCall: {
    kind?: string;
    name?: string;
    locations?: Array<{ path?: string }>;
    rawInput?: Record<string, unknown>;
    [key: string]: unknown;
  };
  options: Array<{ optionId: string; kind?: string; name?: string }>;
}

export interface AcpClientOptions {
  cwd: string;
  agyBin?: string;
  env?: Record<string, string>;
  spawn?: (
    cmd: string[], 
    opts: { 
      cwd: string; 
      env?: Record<string, string>; 
      stdin: "pipe"; 
      stdout: "pipe"; 
      stderr: "pipe" 
    }) => AcpProcess;
  onUpdate?: (params: AcpUpdateParams) => void;
  onPermissionRequest?: (params: AcpPermissionRequestParams) => Promise<string> | string;
  onStderr?: (line: string) => void;
}

async function readLines(stream: ReadableStream<Uint8Array>, onLine: (line: string) => void): Promise<void> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let nl = buf.indexOf("\n");
      while (nl !== -1) {
        const line = buf.slice(0, nl).replace(/\r$/, "");
        buf = buf.slice(nl + 1);
        if (line.trim()) onLine(line);
        nl = buf.indexOf("\n");
      }
    }
    const tail = (buf + decoder.decode()).replace(/\r$/, "").trim();
    if (tail) onLine(tail);
  } finally {
    reader.releaseLock();
  }
}

export class AcpClient {
  readonly exited: Promise<number | null>;

  private readonly proc: AcpProcess;
  private readonly opts: AcpClientOptions;
  private nextId = 1;
  private pending = new Map<number, { method: string; resolve: (v: unknown) => void; reject: (err: Error) => void }>();
  private closed = false;
  private updateHandler?: (params: AcpUpdateParams) => void;

  constructor(options: AcpClientOptions) {
    this.opts = options;
    this.updateHandler = options.onUpdate;
    const bun = (globalThis as { Bun?: { spawn: NonNullable<AcpClientOptions["spawn"]> } }).Bun;
    const spawnFn = options.spawn ?? bun?.spawn.bind(bun);
    if (!spawnFn) throw new Error("Bun runtime (or custom spawn) is required to start `agy acp`");

    this.proc = spawnFn([options.agyBin ?? "agy", "acp"], {
      cwd: options.cwd,
      env: options.env,
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    this.exited = this.proc.exited.then((code) => {
      this.closed = true;
      this.rejectAll(new Error(`ACP process exited with code ${code ?? "null"}`));
      return code;
    });

    void readLines(this.proc.stdout, (line) => this.handleLine(line)).catch((err) => {
      this.rejectAll(new Error(`ACP stdout failed: ${String(err)}`));
    });
    if (this.proc.stderr) {
      void readLines(this.proc.stderr, (line) => this.opts.onStderr?.(line)).catch(() => {});
    }
  }

  async request<T = unknown>(method: string, params?: unknown): Promise<T> {
    if (this.closed) throw new Error("ACP client is closed or exited");
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { method, resolve: resolve as (v: unknown) => void, reject });
      try {
        this.send({ jsonrpc: "2.0", id, method, ...(params !== undefined ? { params } : {}) });
      } catch (err) {
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  notify(method: string, params?: unknown): void {
    if (this.closed) throw new Error("ACP client is closed or exited");
    this.send({ jsonrpc: "2.0", method, ...(params !== undefined ? { params } : {}) });
  }

  initialize() {
    return this.request<Record<string, unknown>>("initialize", {
      protocolVersion: 1,
      clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false },
    });
  }

  newSession(cwd: string = this.opts.cwd) {
    return this.request<{ sessionId: string; [key: string]: unknown }>("session/new", { cwd, mcpServers: [] });
  }

  resumeSession(sessionId: string, cwd: string = this.opts.cwd) {
    return this.request<Record<string, unknown>>("session/resume", { sessionId, cwd, mcpServers: [] });
  }

  setConfigOption(sessionId: string, configId: string, value: string) {
    return this.request<Record<string, unknown>>("session/set_config_option", { sessionId, configId, value });
  }

  prompt(sessionId: string, text: string) {
    return this.request<{ stopReason: string; usage?: Record<string, unknown>; [key: string]: unknown }>(
      "session/prompt",
      { sessionId, prompt: [{ type: "text", text }] },
    );
  }

  cancel(sessionId: string): void {
    this.notify("session/cancel", { sessionId });
  }

  get isClosed(): boolean {
    return this.closed;
  }

  setUpdateHandler(fn?: (params: AcpUpdateParams) => void): void {
    this.updateHandler = fn;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.rejectAll(new Error("ACP client closed"));
    try { this.proc.stdin.end(); } catch {}
    try { this.proc.kill(); } catch {}
    await this.exited.catch(() => {});
  }

  private send(payload: Record<string, unknown>): void {
    this.proc.stdin.write(JSON.stringify(payload) + "\n");
    this.proc.stdin.flush?.();
  }

  private rejectAll(err: Error): void {
    for (const [id, entry] of this.pending) {
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  private handleLine(line: string): void {
    if (!line.startsWith("{")) {
      this.opts.onStderr?.(`[non-json stdout] ${line}`);
      return;
    }
    let msg: { id?: number | string; method?: string; params?: unknown; result?: unknown; error?: { code: number; message: string } };
    try {
      msg = JSON.parse(line);
    } catch (err) {
      this.opts.onStderr?.(`[invalid json stdout] ${String(err)}: ${line.slice(0, 200)}`);
      return;
    }

    if (typeof msg.method === "string" && msg.id !== undefined) {
      void this.handleServerRequest(msg.id, msg.method, msg.params);
    } else if (typeof msg.method === "string") {
      if (msg.method === "session/update" && msg.params) this.updateHandler?.(msg.params as AcpUpdateParams);
    } else if (typeof msg.id === "number") {
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      if (msg.error) entry.reject(new Error(`ACP ${entry.method} failed (${msg.error.code}): ${msg.error.message}`));
      else entry.resolve(msg.result);
    }
  }

  private async handleServerRequest(id: number | string, method: string, params: unknown): Promise<void> {
    if (method !== "session/request_permission" || !this.opts.onPermissionRequest) {
      return this.reply(id, { error: { code: -32601, message: `Unsupported method: ${method}` } });
    }
    try {
      const optionId = await this.opts.onPermissionRequest(params as AcpPermissionRequestParams);
      this.reply(id, { result: { outcome: { outcome: "selected", optionId } } });
    } catch (err) {
      this.reply(id, { error: { code: -32603, message: err instanceof Error ? err.message : String(err) } });
    }
  }

  private reply(id: number | string, body: { result: unknown } | { error: { code: number; message: string } }): void {
    if (this.closed) return;
    try { this.send({ jsonrpc: "2.0", id, ...body }); } catch {}
  }
}

export interface AcpSession {
  client?: AcpClient;
  sessionId: string;
  model: string;
  permissionMode: string;
  key: string;
  updatedAtMs: number;
  busy: boolean;
}

export class AcpSessionManager {
  private sessions = new Map<string, AcpSession>();
  private timers = new Map<AcpSession, ReturnType<typeof setTimeout>>();
  private watched = new WeakSet<AcpClient>();
  private readonly storePath?: string;
  private readonly maxLive: number;
  private readonly idleMs: number;

  constructor(options: { storePath?: string; maxLiveProcesses?: number; idleMs?: number } = {}) {
    this.storePath = options.storePath;
    this.maxLive = options.maxLiveProcesses ?? 4;
    this.idleMs = options.idleMs ?? 15 * 60 * 1000;
    this.loadFromDisk();
  }

  lookup(prevKey: string): AcpSession | undefined {
    const s = this.sessions.get(prevKey);
    if (!s) return undefined;
    if (s.client?.isClosed) s.client = undefined;
    return s;
  }

  enforceLiveCap(exclude?: AcpSession): void {
    while (true) {
      const live = [...this.sessions.values()].filter((s) => s !== exclude && s.client && !s.client.isClosed);
      if (live.length < this.maxLive) return;
      const oldestIdle = live.filter((s) => !s.busy).sort((a, b) => a.updatedAtMs - b.updatedAtMs)[0];
      if (!oldestIdle) return;
      this.stopProcess(oldestIdle);
    }
  }

  save(session: AcpSession, nextKey: string): void {
    if (!nextKey) return;
    if (session.key && this.sessions.get(session.key) === session) {
      this.sessions.delete(session.key);
    }
    session.key = nextKey;
    session.updatedAtMs = Date.now();
    session.busy = false;
    this.sessions.set(nextKey, session);
    if (session.client && !session.client.isClosed) {
      this.scheduleIdleStop(session);
      if (!this.watched.has(session.client)) {
        const client = session.client;
        this.watched.add(client);
        void client.exited.then(() => {
          if (session.client === client) session.client = undefined;
        });
      }
    }
    this.persist();
  }

  async closeAll(): Promise<void> {
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
    const clients: AcpClient[] = [];
    for (const s of this.sessions.values()) {
      if (s.client) {
        clients.push(s.client);
        s.client = undefined;
      }
    }
    await Promise.all(clients.map((c) => c.close()));
  }

  private stopProcess(session: AcpSession): void {
    const t = this.timers.get(session);
    if (t) clearTimeout(t);
    this.timers.delete(session);
    const client = session.client;
    session.client = undefined;
    if (client) void client.close();
  }

  private scheduleIdleStop(session: AcpSession): void {
    const prev = this.timers.get(session);
    if (prev) clearTimeout(prev);
    const timer = setTimeout(() => {
      this.timers.delete(session);
      if (!session.busy) this.stopProcess(session);
    }, this.idleMs);
    timer.unref?.();
    this.timers.set(session, timer);
  }

  private loadFromDisk(): void {
    if (!this.storePath || !existsSync(this.storePath)) return;
    try {
      const raw = JSON.parse(readFileSync(this.storePath, "utf-8")) as Record<
        string,
        { sessionId?: string; updatedAtMs?: number }
      >;
      for (const [key, v] of Object.entries(raw || {})) {
        if (!v?.sessionId) continue;
        this.sessions.set(key, {
          sessionId: v.sessionId,
          model: "",
          permissionMode: "",
          key,
          updatedAtMs: Number(v.updatedAtMs || 0),
          busy: false,
        });
      }
    } catch {
      // Ignore corrupt/unreadable session store on startup.
    }
  }

  private persist(): void {
    if (!this.storePath) return;
    try {
      mkdirSync(dirname(this.storePath), { recursive: true });
      const data: Record<string, { sessionId: string; updatedAtMs: number }> = {};
      for (const [key, s] of this.sessions) {
        data[key] = { sessionId: s.sessionId, updatedAtMs: s.updatedAtMs };
      }
      const tmp = `${this.storePath}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(data, null, 2), "utf-8");
      renameSync(tmp, this.storePath);
    } catch {
      // Ignore disk persistence failures so active chat turns aren't disrupted.
    }
  }
}

export interface AcpSseOptions {
  cwd: string;
  agyBin?: string;
  env?: Record<string, string>;
  spawn?: AcpClientOptions["spawn"];
  model: string;
  permissionMode?: string;
  prompt: string;
  completionId: string;
  created: number;
  manager?: AcpSessionManager;
  session?: AcpSession;
  keepAlive?: boolean;
  signal?: AbortSignal;
  onPermissionRequest?: AcpClientOptions["onPermissionRequest"];
  onFinish?: (info: {
    session: AcpSession;
    responseText: string;
    stopReason: string;
    usage: ReturnType<typeof mapAcpUsage>;
    rawUsage: Record<string, unknown>;
  }) => Promise<void> | void;
}

export function decidePermission(
  req: AcpPermissionRequestParams,
  workspaceDir: string,
  userHome: string = homedir(),
): string {
  const allow = req.options.find((o) => o.kind?.startsWith("allow"));
  const deny = req.options.find((o) => o.kind?.startsWith("reject")) ?? req.options[0];
  if (!deny) throw new Error("Permission request contained no options");

  const root = resolve(workspaceDir).replace(/\/+$/, "") || "/";
  const skillsRoots = [join(userHome, ".gemini", "skills"), join(userHome, ".gemini", "config", "skills")].map((p) =>
    resolve(p).replace(/\/+$/, ""),
  );
  const inDir = (abs: string, dir: string) => abs === dir || (dir === "/" ? true : abs.startsWith(dir + "/"));

  const paths: string[] = [];
  for (const loc of req.toolCall.locations ?? []) {
    if (typeof loc?.path === "string" && loc.path.trim()) paths.push(loc.path);
  }
  const raw = req.toolCall.rawInput;
  for (const key of ["Path", "path"]) {
    if (typeof raw?.[key] === "string" && (raw[key] as string).trim()) paths.push(raw[key] as string);
  }

  const outside = paths.some((p) => {
    const abs = resolve(root, p);
    if (inDir(abs, root)) return false;
    return !(req.toolCall.kind === "read" && skillsRoots.some((dir) => inDir(abs, dir)));
  });
  if (outside) return deny.optionId;
  if (req.toolCall.kind === "execute" || paths.length > 0) return allow?.optionId ?? deny.optionId;
  return deny.optionId;
}

export function mapAcpUsage(raw: Record<string, unknown> = {}) {
  const input = Number(raw.inputTokens || 0);
  const cached = Number(raw.cachedReadTokens || 0);
  const output = Number(raw.outputTokens || 0);
  const thought = Number(raw.thoughtTokens || 0);
  const prompt_tokens = input + cached;
  const completion_tokens = output + thought;
  return {
    prompt_tokens,
    completion_tokens,
    total_tokens: Number(raw.totalTokens || prompt_tokens + completion_tokens),
    prompt_tokens_details: { cached_tokens: cached },
    completion_tokens_details: { reasoning_tokens: thought },
  };
}

function isRetryableAcpError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /exited|closed|stdout failed|auth|login|unauthenticated|\b401\b/i.test(msg);
}

async function ensureSession(
  opts: AcpSseOptions,
  existing: AcpSession | undefined,
  onUpdate: (p: AcpUpdateParams) => void,
  onClient: (c: AcpClient) => void,
): Promise<AcpSession> {
  if (existing?.client && !existing.client.isClosed) {
    onClient(existing.client);
    existing.client.setUpdateHandler(onUpdate);
    return existing;
  }

  opts.manager?.enforceLiveCap(existing);
  const client = new AcpClient({
    cwd: opts.cwd,
    agyBin: opts.agyBin,
    env: opts.env,
    spawn: opts.spawn,
    onPermissionRequest: opts.onPermissionRequest ?? ((req) => decidePermission(req, opts.cwd)),
  });
  onClient(client);
  client.setUpdateHandler(onUpdate);
  await client.initialize();

  if (existing?.sessionId) {
    try {
      await client.resumeSession(existing.sessionId, opts.cwd);
      existing.client = client;
      existing.model = "";
      existing.permissionMode = "";
      return existing;
    } catch {}
  }
  const { sessionId } = await client.newSession(opts.cwd);
  return { client, sessionId, model: "", permissionMode: "", key: existing?.key ?? "", updatedAtMs: Date.now(), busy: true };
}

export function createAcpSseStream(opts: AcpSseOptions): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let activeClient: AcpClient | undefined;
  let activeSessionId = "";
  let aborted = false;

  const triggerCancel = () => {
    if (aborted) return;
    aborted = true;
    if (activeClient && activeSessionId && !activeClient.isClosed) {
      try { activeClient.cancel(activeSessionId); } catch {}
    }
  };

  return new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (obj: unknown) => {
        if (aborted) return;
        try { controller.enqueue(encoder.encode(`data: ${JSON.stringify(obj)}\n\n`)); } catch {}
      };
      const chunk = (delta: Record<string, unknown>, finish_reason: string | null = null, extra: Record<string, unknown> = {}) =>
        send({ id: opts.completionId, object: "chat.completion.chunk", created: opts.created, model: opts.model, choices: [{ index: 0, delta, finish_reason }], ...extra });

      const collected: string[] = [];
      let emittedAny = false;
      chunk({ role: "assistant", content: "" });

      const onUpdate = ({ update }: AcpUpdateParams) => {
        const text = (update.content as { text?: string } | undefined)?.text;
        if (!text) return;
        emittedAny = true;
        if (update.sessionUpdate === "agent_thought_chunk") chunk({ reasoning_content: text });
        else if (update.sessionUpdate === "agent_message_chunk") {
          collected.push(text);
          chunk({ content: text });
        }
      };

      opts.signal?.addEventListener("abort", triggerCancel, { once: true });
      if (opts.signal?.aborted) triggerCancel();

      let session = opts.session;
      let succeeded = false;

      try {
        for (let attempt = 0; attempt < 2 && !aborted; attempt++) {
          try {
            session = await ensureSession(opts, session, onUpdate, (c) => { activeClient = c; });
            const client = session.client!;
            session.busy = true;
            activeSessionId = session.sessionId;

            if (opts.permissionMode === "accept-edits" && session.permissionMode !== "accept-edits") {
              await client.setConfigOption(session.sessionId, "mode", "accept-edits");
              session.permissionMode = "accept-edits";
            }
            if (session.model !== opts.model) {
              await client.setConfigOption(session.sessionId, "model", opts.model);
              session.model = opts.model;
            }
            const result = await client.prompt(session.sessionId, opts.prompt);
            const rawUsage = result.usage ?? {};
            const usage = mapAcpUsage(rawUsage);
            succeeded = true;
            if (!aborted) {
              await opts.onFinish?.({ session, responseText: collected.join("").trim(), stopReason: result.stopReason || "end_turn", usage, rawUsage });
              chunk({}, "stop", { usage });
            }
            break;
          } catch (err) {
            if (attempt === 1 || emittedAny || aborted || !isRetryableAcpError(err)) throw err;
            if (activeClient) await activeClient.close();
            if (session) session.client = undefined;
            activeClient = undefined;
          }
        }
      } catch (err) {
        succeeded = false;
        send({ error: { message: err instanceof Error ? err.message : String(err), type: "AgyAcpStreamError" } });
      } finally {
        opts.signal?.removeEventListener("abort", triggerCancel);
        if (session) session.busy = false;
        activeClient?.setUpdateHandler(undefined);
        if (activeClient && (!opts.keepAlive || !succeeded)) {
          await activeClient.close();
          if (session && session.client === activeClient) session.client = undefined;
        }
        try {
          if (!aborted) controller.enqueue(encoder.encode("data: [DONE]\n\n"));
          controller.close();
        } catch {}
      }
    },
    cancel: triggerCancel,
  });
}
