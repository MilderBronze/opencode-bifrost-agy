import { randomUUID } from "node:crypto";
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

// Watchman: a tiny background shell loop that kills agy within ~2s if OpenCode (our parent) dies, even on kill -9.
// It exits by itself once agy exits. `exec` replaces the shell with agy, so the spawned PID and stdio belong to agy.
const WATCHMAN =
  'parent=$PPID; (while kill -0 "$parent" && kill -0 $$; do sleep 2; done; kill -9 $$) </dev/null >/dev/null 2>&1 & exec "$0" "$@"';

export class AcpClient {
  readonly exited: Promise<number | null>;

  private readonly proc: AcpProcess;
  private readonly opts: AcpClientOptions;
  private nextId = 1;
  private pending = new Map<number, { method: string; resolve: (v: unknown) => void; reject: (err: Error) => void }>();
  private closed = false;
  private updateHandler?: (params: AcpUpdateParams) => void;
  private permissionHandler?: AcpClientOptions["onPermissionRequest"];

  constructor(options: AcpClientOptions) {
    this.opts = options;
    this.updateHandler = options.onUpdate;
    this.permissionHandler = options.onPermissionRequest;
    const bun = (globalThis as { Bun?: { spawn: NonNullable<AcpClientOptions["spawn"]> } }).Bun;
    const spawnFn = options.spawn ?? bun?.spawn.bind(bun);
    if (!spawnFn) throw new Error("Bun runtime (or custom spawn) is required to start `agy acp`");

    const agyCmd = [options.agyBin ?? "agy", "acp"];
    this.proc = spawnFn(process.platform === "win32" ? agyCmd : ["/bin/sh", "-c", WATCHMAN, ...agyCmd], {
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

  setPermissionHandler(fn?: AcpClientOptions["onPermissionRequest"]): void {
    this.permissionHandler = fn;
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
    const handler = this.permissionHandler;
    if (method !== "session/request_permission" || !handler) {
      return this.reply(id, { error: { code: -32601, message: `Unsupported method: ${method}` } });
    }
    try {
      const optionId = await handler(params as AcpPermissionRequestParams);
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

// OpenCode 1.19 only shows Allow/Reject for its built-in tools, so we borrow `bash` (set to "ask" for the agy agent).
// Allow runs a harmless printf whose OUTPUT is the marker; Reject never runs it, so the marker never appears.
export const APPROVAL_TOOL = "bash";
export const APPROVAL_MARKER = "AGY_APPROVED";

export function approvalCommand(action: string, detail: string): string {
  // agy's text only goes into a comment; strip control chars so a newline can't end the comment and run code.
  const safe = `${action}: ${detail}`.replace(/[\x00-\x1f\x7f]+/g, " ").slice(0, 300);
  return `printf 'AGY_%s\\n' APPROVED  # agy wants to ${safe}`;
}

export function rejectionFollowUp(req: AcpPermissionRequestParams, feedback?: string): string {
  const raw = req.toolCall.rawInput;
  const action = String(req.toolCall.name ?? req.toolCall.kind ?? "tool");
  const detail = String(raw?.CommandLine ?? raw?.Path ?? req.toolCall.locations?.[0]?.path ?? req.toolCall.title ?? "");
  const note = feedback?.trim() ? `\nMessage from OpenCode: ${feedback.trim().slice(0, 1000)}` : "";
  return (
    `The user rejected your request to ${action}${detail ? `: ${detail}` : ""}. Do not retry that action.${note}\n` +
    `Continue the user's original task without it: do the remaining parts you can, and briefly say what you skipped.`
  );
}

type PromptResult = Awaited<ReturnType<AcpClient["prompt"]>>;

// One running `session/prompt` that can outlive a single HTTP request while agy waits for the user's Allow/Reject.
interface AcpTurn {
  prompt: Promise<PromptResult>;
  pending?: { req: AcpPermissionRequestParams; answer: (allow: boolean) => void };
  wake?: () => void; // set by the HTTP stream currently attached to this turn
}

export interface AcpSession {
  client?: AcpClient;
  sessionId: string;
  model: string;
  permissionMode: string;
  key: string;
  updatedAtMs: number;
  busy: boolean;
  turn?: AcpTurn;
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
  permissionAnswer?: "allow" | "deny"; // set on HTTP #2: the user's click in OpenCode's dialog
  permissionFeedback?: string; // on deny: OpenCode's tool result text (may include the user's reason)
  permissionTimeoutMs?: number; // default 5 minutes
  onPark?: (info: { session: AcpSession }) => Promise<void> | void;
  onFinish?: (info: {
    session: AcpSession;
    responseText: string;
    stopReason: string;
    usage: ReturnType<typeof mapAcpUsage>;
    rawUsage: Record<string, unknown>;
  }) => Promise<void> | void;
}

// "allow": answer agy right away. "ask": park agy and show OpenCode's Allow/Reject dialog.
export function decidePermission(
  req: AcpPermissionRequestParams,
  workspaceDir: string,
  userHome: string = homedir(),
): "allow" | "ask" {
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

  if (req.toolCall.kind === "execute" || paths.length === 0) return "ask";
  const allSafe = paths.every((p) => {
    const abs = resolve(root, p);
    return inDir(abs, root) || (req.toolCall.kind === "read" && skillsRoots.some((dir) => inDir(abs, dir)));
  });
  return allSafe ? "allow" : "ask";
}

function pickOption(req: AcpPermissionRequestParams, allow: boolean): string {
  const opt =
    req.options.find((o) => o.kind?.startsWith(allow ? "allow" : "reject")) ??
    req.options.find((o) => o.kind?.startsWith("reject")) ??
    req.options[0];
  if (!opt) throw new Error("Permission request contained no options");
  return opt.optionId;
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
  const client = new AcpClient({ cwd: opts.cwd, agyBin: opts.agyBin, env: opts.env, spawn: opts.spawn });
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

      let updateCount = 0;
      const onUpdate = ({ update }: AcpUpdateParams) => {
        const text = (update.content as { text?: string } | undefined)?.text;
        if (!text) return;
        emittedAny = true;
        updateCount++;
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
      let parked = false;

      // agy asked for something we must not auto-answer: keep agy waiting until the user clicks in OpenCode (HTTP #2).
      const onPermission = (s: AcpSession, client: AcpClient, req: AcpPermissionRequestParams): string | Promise<string> => {
        if (decidePermission(req, opts.cwd) === "allow") return pickOption(req, true);
        const turn = s.turn;
        if (!turn) return pickOption(req, false);
        return new Promise<string>((answer) => {
          const timer = setTimeout(() => {
            // No answer in time: deny, then stop agy so it can't keep working unseen (sessionId stays saved for session/resume).
            turn.pending = undefined;
            if (s.turn === turn) s.turn = undefined;
            s.busy = false;
            answer(pickOption(req, false));
            setTimeout(() => { try { client.cancel(s.sessionId); } catch {} void client.close(); }, 0);
          }, opts.permissionTimeoutMs ?? 5 * 60_000);
          timer.unref?.();
          turn.pending = { req, answer: (allow) => { clearTimeout(timer); answer(pickOption(req, allow)); } };
          turn.wake?.();
        });
      };

      try {
        if (opts.permissionAnswer && !session?.turn) {
          // Late click (after the timeout, or after a restart): agy is no longer waiting for it.
          const text = "The permission request expired (no answer within 5 minutes), so agy stopped that step. Send a new message to continue.";
          chunk({ content: text });
          const usage = mapAcpUsage();
          if (session) await opts.onFinish?.({ session, responseText: text, stopReason: "expired", usage, rawUsage: {} });
          chunk({}, "stop", { usage });
          succeeded = true;
        }
        for (let attempt = 0; attempt < 2 && !aborted && !succeeded; attempt++) {
          try {
            session = await ensureSession(opts, session, onUpdate, (c) => { activeClient = c; });
            const s = session;
            const client = s.client!;
            s.busy = true;
            activeSessionId = s.sessionId;
            client.setPermissionHandler((req) => onPermission(s, client, req));

            if (s.turn?.pending && !opts.permissionAnswer) {
              // A new user message arrived instead of an answer: reject the old question and cancel that step first.
              const old = s.turn;
              const p = old.pending!;
              old.pending = undefined;
              client.setUpdateHandler(undefined); // don't leak the old step's output into this response
              p.answer(false);
              try { client.cancel(s.sessionId); } catch {}
              await old.prompt.catch(() => {});
              client.setUpdateHandler(onUpdate);
              s.turn = undefined;
            }

            if (!s.turn) {
              if (opts.permissionMode === "accept-edits" && s.permissionMode !== "accept-edits") {
                await client.setConfigOption(s.sessionId, "mode", "accept-edits");
                s.permissionMode = "accept-edits";
              }
              if (s.model !== opts.model) {
                await client.setConfigOption(s.sessionId, "model", opts.model);
                s.model = opts.model;
              }
              const prompt = client.prompt(s.sessionId, opts.prompt);
              prompt.catch(() => {}); // may settle after every HTTP stream has ended
              s.turn = { prompt };
            }

            // Wait for whichever comes first: agy finishes the turn, or agy needs the user's Allow/Reject.
            let turn = s.turn;
            const waitFor = (t: AcpTurn) => {
              const needsUser = new Promise<"park">((res) => { t.wake = () => res("park"); });
              return Promise.race([t.prompt, needsUser]).finally(() => { t.wake = undefined; });
            };
            let denied: AcpPermissionRequestParams | undefined;
            const updatesBeforeAnswer = updateCount;
            const outcomePromise = waitFor(turn);
            if (turn.pending && opts.permissionAnswer) {
              const p = turn.pending;
              turn.pending = undefined;
              if (opts.permissionAnswer === "deny") denied = p.req;
              p.answer(opts.permissionAnswer === "allow");
            }
            let outcome = await outcomePromise;

            // Real agy ends its turn as soon as a permission is rejected, saying nothing. Tell it what happened in
            // the same session so it carries on without that step, like a model receiving a rejected tool result.
            if (outcome !== "park" && denied && !aborted && updateCount === updatesBeforeAnswer) {
              const followUp = client.prompt(s.sessionId, rejectionFollowUp(denied, opts.permissionFeedback));
              followUp.catch(() => {});
              turn = { prompt: followUp };
              s.turn = turn;
              outcome = await waitFor(turn);
            }

            if (outcome === "park") {
              const req = turn.pending!.req;
              const raw = req.toolCall.rawInput;
              const action = String(req.toolCall.name ?? req.toolCall.kind ?? "tool");
              const detail = String(raw?.CommandLine ?? raw?.Path ?? req.toolCall.locations?.[0]?.path ?? req.toolCall.title ?? "");
              chunk({ content: `\n\nagy wants permission to ${action}: ${detail}\n` });
              chunk({
                tool_calls: [{
                  index: 0,
                  id: `call_${randomUUID().replace(/-/g, "").slice(0, 24)}`,
                  type: "function",
                  function: {
                    name: APPROVAL_TOOL,
                    arguments: JSON.stringify({
                      command: approvalCommand(action, detail),
                      description: `Approve: agy wants to ${action}`,
                      workdir: opts.cwd,
                    }),
                  },
                }],
              });
              chunk({}, "tool_calls");
              parked = succeeded = true;
              await opts.onPark?.({ session: s });
              break;
            }

            s.turn = undefined;
            const rawUsage = outcome.usage ?? {};
            const usage = mapAcpUsage(rawUsage);
            succeeded = true;
            if (!aborted) {
              await opts.onFinish?.({ session: s, responseText: collected.join("").trim(), stopReason: outcome.stopReason || "end_turn", usage, rawUsage });
              chunk({}, "stop", { usage });
            }
            break;
          } catch (err) {
            if (session) session.turn = undefined;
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
        if (session) session.busy = parked; // a parked agy stays "busy" so idle/cap cleanup leaves it alone
        activeClient?.setUpdateHandler(undefined);
        if (activeClient && !parked && (!opts.keepAlive || !succeeded)) {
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
