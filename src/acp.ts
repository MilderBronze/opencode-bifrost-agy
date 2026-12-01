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

  constructor(options: AcpClientOptions) {
    this.opts = options;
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

  setConfigOption(sessionId: string, configId: string, value: string) {
    return this.request<Record<string, unknown>>("session/set_config_option", { sessionId, configId, value });
  }

  prompt(sessionId: string, text: string) {
    return this.request<{ stopReason: string; usage?: Record<string, unknown>; [key: string]: unknown }>(
      "session/prompt",
      { sessionId, prompt: [{ type: "text", text }] },
    );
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
      if (msg.method === "session/update" && msg.params) this.opts.onUpdate?.(msg.params as AcpUpdateParams);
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
  onFinish?: (info: {
    sessionId: string;
    responseText: string;
    stopReason: string;
    usage: ReturnType<typeof mapAcpUsage>;
    rawUsage: Record<string, unknown>;
  }) => Promise<void> | void;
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

export function createAcpSseStream(opts: AcpSseOptions): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (obj: unknown) => controller.enqueue(encoder.encode(`data: ${JSON.stringify(obj)}\n\n`));
      const chunk = (delta: Record<string, unknown>, finish_reason: string | null = null, extra: Record<string, unknown> = {}) =>
        send({
          id: opts.completionId,
          object: "chat.completion.chunk",
          created: opts.created,
          model: opts.model,
          choices: [{ index: 0, delta, finish_reason }],
          ...extra,
        });

      const collected: string[] = [];
      chunk({ role: "assistant", content: "" });

      const client = new AcpClient({
        cwd: opts.cwd,
        agyBin: opts.agyBin,
        env: opts.env,
        spawn: opts.spawn,
        onUpdate({ update }) {
          const text = (update.content as { text?: string } | undefined)?.text;
          if (!text) return;
          if (update.sessionUpdate === "agent_thought_chunk") {
            chunk({ reasoning_content: text });
          } else if (update.sessionUpdate === "agent_message_chunk") {
            collected.push(text);
            chunk({ content: text });
          }
        },
        onPermissionRequest(req) {
          const deny = req.options.find((o) => o.kind?.startsWith("reject")) ?? req.options[0];
          if (!deny) throw new Error("Permission request contained no options");
          return deny.optionId;
        },
      });

      try {
        await client.initialize();
        const { sessionId } = await client.newSession(opts.cwd);
        if (opts.permissionMode === "accept-edits") {
          await client.setConfigOption(sessionId, "mode", "accept-edits");
        }
        await client.setConfigOption(sessionId, "model", opts.model);
        const result = await client.prompt(sessionId, opts.prompt);
        const rawUsage = result.usage ?? {};
        const usage = mapAcpUsage(rawUsage);
        await opts.onFinish?.({
          sessionId,
          responseText: collected.join("").trim(),
          stopReason: result.stopReason || "end_turn",
          usage,
          rawUsage,
        });
        chunk({}, "stop", { usage });
      } catch (err) {
        send({
          error: {
            message: err instanceof Error ? err.message : String(err),
            type: "AgyAcpStreamError",
          },
        });
      } finally {
        await client.close();
        controller.enqueue(encoder.encode("data: [DONE]\n\n"));
        controller.close();
      }
    },
  });
}
