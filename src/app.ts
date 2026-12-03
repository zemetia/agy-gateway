import multipart from '@fastify/multipart';
import websocket from '@fastify/websocket';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import { ACCOUNT_ID_RE, AccountError, VerificationError, type AccountRegistry } from './accounts.js';
import { isVerificationUrl } from './verification.js';
import { ArtifactError, readArtifact } from './artifacts.js';
import { McpStoreError, type McpStore } from './mcp-store.js';
import { StoreError } from './store.js';
import { mkdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { RateLimiter, TokenAuth } from './auth.js';
import type { Config } from './config.js';
import { EVENT_VERSION, type SessionEvent } from './events.js';
import { FileRejected, sanitizeFilename, uniqueName, validateInputFile } from './files.js';
import type { Redactor } from './redact.js';
import { LoginManager, SIGN_IN_URL } from './login.js';
import { SessionError, SessionManager, type Session } from './sessions.js';
import { isTaskId, QueueFullError, TaskManager, type InputFile, type TaskRecord } from './tasks.js';

declare module 'fastify' {
  interface FastifyRequest {
    ownerId: string;
    /** The caller's app folder in the file store. */
    appId: string;
    /** GET /v1/accounts only: e-mail addresses stay in the response. */
    keepEmails?: boolean;
  }
}

export type AppDeps = { cfg: Config; tasks: TaskManager; accounts: AccountRegistry; sessions?: SessionManager; logins?: LoginManager; mcpStore?: McpStore; logStream?: NodeJS.WritableStream };

const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
/** Library file names: flat, with an extension. */
const LIB_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,110}\.[A-Za-z0-9]{1,8}$/;
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
/** Links the gateway builds itself; artifact names in them were already redacted (or aliased). */
const OWN_LINK = new RegExp(
  `^/v1/(?:(?:tasks|sessions)/${UUID}(?:/(?:events|ws|messages|stop|artifacts/([^\\s?#]*)))?|accounts/[a-z0-9][a-z0-9_-]{0,31}/(?:login|login/code|credential|logout))$`,
);
const QUERY_SECRET = /^(?:token|access_token|auth|authorization|api_key|apikey|key|bearer)$/i;

const boolish = z.preprocess((v) => (typeof v === 'string' ? ['1', 'true', 'yes', 'on'].includes(v.toLowerCase()) : v), z.boolean());
const effort = z.enum(['low', 'medium', 'high', 'xhigh', 'max']);
const jsonFiles = (cfg: Config) =>
  z
    .array(z.object({ name: z.string().min(1).max(255), mime: z.string().max(200).optional(), contentBase64: z.string().min(1) }))
    .max(cfg.maxFiles)
    .optional();
const onBusy = z.enum(['queue', 'interrupt'], { message: 'onBusy must be "queue" or "interrupt" (mid-turn steer is not supported by agy, see README)' });

function taskSchema(cfg: Config) {
  return z
    .object({
      prompt: z.string().trim().min(1, 'prompt is required').max(cfg.maxPromptChars),
      model: z.string().regex(MODEL_RE, 'invalid model id').optional(),
      tier: z.string().regex(/^[a-z0-9-]{1,32}$/, 'invalid tier').optional(),
      effort: effort.optional(),
      timeoutSec: z.coerce.number().int().min(5).max(cfg.maxTimeoutSec).optional(),
      mode: z.enum(['sync', 'async']).default('async'),
      account: z.string().trim().min(1).max(200).optional(),
      inlineArtifacts: boolish.default(false),
      files: jsonFiles(cfg),
    })
    .refine((b) => !(b.model && b.tier), { message: 'use either model or tier, not both' });
}

function sessionSchema(cfg: Config) {
  return z
    .object({
      model: z.string().regex(MODEL_RE, 'invalid model id').optional(),
      tier: z.string().regex(/^[a-z0-9-]{1,32}$/, 'invalid tier').optional(),
      effort: effort.optional(),
      account: z.string().trim().min(1).max(200).optional(),
      /** Optional first message. */
      text: z.string().trim().min(1).max(cfg.maxPromptChars).optional(),
      timeoutSec: z.coerce.number().int().min(5).max(cfg.maxTimeoutSec).optional(),
      files: jsonFiles(cfg),
    })
    .refine((b) => !(b.model && b.tier), { message: 'use either model or tier, not both' });
}

function messageSchema(cfg: Config) {
  return z.object({
    text: z.string().trim().min(1, 'text is required').max(cfg.maxPromptChars),
    onBusy: onBusy.default('queue'),
    timeoutSec: z.coerce.number().int().min(5).max(cfg.maxTimeoutSec).optional(),
    files: jsonFiles(cfg),
  });
}

const wsCommand = (cfg: Config) =>
  z.discriminatedUnion('type', [
    z.object({ type: z.literal('message'), requestId: z.string().max(100).optional(), text: z.string().trim().min(1).max(cfg.maxPromptChars), onBusy: onBusy.default('queue'), timeoutSec: z.number().int().min(5).max(cfg.maxTimeoutSec).optional() }),
    z.object({ type: z.literal('stop'), requestId: z.string().max(100).optional(), clearQueue: z.boolean().default(false) }),
    z.object({ type: z.literal('ping'), requestId: z.string().max(100).optional() }),
  ]);

class BadRequest extends Error {}

type RawUpload = { name: string; mime: string | undefined; data: Buffer };

export async function buildApp({ cfg, tasks, accounts, sessions: given, logins: givenLogins, mcpStore: givenMcpStore, logStream }: AppDeps): Promise<FastifyInstance> {
  const redactor = tasks.redactor;
  const mcpStore = givenMcpStore ?? tasks.mcpStore;
  const logins = givenLogins ?? new LoginManager(accounts, redactor, { agyBin: cfg.agyBin, timeoutMs: cfg.loginTimeoutMs, killGraceMs: cfg.killGraceMs });
  const sessions = given ?? new SessionManager({ cfg, accounts, redactor, slots: tasks.slots, store: tasks.store, mcpStore });
  const store = tasks.store;
  if (!given) {
    await sessions.init();
    sessions.start();
  }

  // Log arguments: strings and plain data are redacted; framework objects (request, reply, errors)
  // are left to the serializers below, which reduce them to a few safe fields. Walking them here
  // would mean walking the whole server object graph on every request.
  const plain = (v: unknown): v is object => v !== null && typeof v === 'object' && (Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
  const scrub = (v: unknown, depth = 0): unknown => {
    if (typeof v === 'string') return redactor.redact(v);
    if (!plain(v) || depth > 8) return v;
    if (Array.isArray(v)) return v.map((x) => scrub(x, depth + 1));
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, typeof x === 'string' && /secret|passw|token|credential|authorization|cookie/i.test(k) ? '[REDACTED]' : scrub(x, depth + 1)]));
  };
  const app = Fastify({
    logger:
      cfg.logLevel === 'silent'
        ? false
        : {
            level: cfg.logLevel,
            // No hostname in log lines.
            base: { pid: process.pid },
            ...(logStream ? { stream: logStream } : {}),
            redact: { paths: ['req.headers.authorization', 'req.headers.cookie'], censor: '[redacted]' },
            serializers: {
              // The route pattern only: the raw URL could carry a query string a client should not have sent.
              req: (r: FastifyRequest) => ({ method: r.method, route: r.routeOptions?.url ?? 'unmatched', reqId: r.id }),
              // No stack: it holds absolute paths of the gateway's own files.
              err: (e: Error & { code?: unknown }) => ({ ...redactor.deep({ type: e.name, message: e.message, code: typeof e.code === 'string' ? e.code : undefined }), stack: '' }),
            },
            // Every log line passes the redactor as well.
            hooks: {
              logMethod(args, method) {
                return method.apply(this, args.map((a) => scrub(a)) as Parameters<typeof method>);
              },
            },
          },
    bodyLimit: Math.ceil(cfg.maxRequestBytes * 1.37) + cfg.maxPromptChars * 4 + 64 * 1024,
    trustProxy: false,
  });

  const auth = new TokenAuth(cfg.tokens, cfg.tokenNames);
  const adminAuth = new TokenAuth(cfg.adminTokens);
  const limiter = new RateLimiter(cfg.rateLimitPerMin);
  const pruneTimer = setInterval(() => limiter.prune(), 60_000);
  pruneTimer.unref();
  app.addHook('onClose', async () => {
    clearInterval(pruneTimer);
    if (!given) await sessions.close();
    if (!givenLogins) logins.close();
  });
  const schema = taskSchema(cfg);
  const sSchema = sessionSchema(cfg);
  const mSchema = messageSchema(cfg);
  const wsSchema = wsCommand(cfg);

  await app.register(multipart, {
    limits: {
      fileSize: cfg.maxFileBytes,
      files: cfg.maxFiles,
      fields: 20,
      fieldSize: cfg.maxPromptChars * 4 + 1024,
      parts: cfg.maxFiles + 20,
    },
  });
  await app.register(websocket, { options: { maxPayload: cfg.wsMaxMessageBytes } });
  // Many clients send "content-type: application/json" on DELETE/POST without a body: treat as {}.
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => {
    if (typeof body !== 'string' || body.trim() === '') return done(null, {});
    try {
      done(null, JSON.parse(body));
    } catch {
      done(Object.assign(new Error('invalid JSON body'), { statusCode: 400 }), undefined);
    }
  });

  // Safety net: every JSON response goes through the redactor, whatever route produced it.
  const safeLink = (s: string) => {
    // Google's sign-in page for POST /v1/accounts/:id/login: public client id, PKCE challenge and
    // state only. The owner needs it intact; nothing secret is in it.
    if (SIGN_IN_URL.test(s)) return true;
    // Google's verification / appeal link for a blocked account (allowlisted Google hosts only).
    if (isVerificationUrl(s)) return true;
    const m = OWN_LINK.exec(s);
    if (!m) return false;
    if (m[1] === undefined) return true;
    let name: string;
    try {
      name = decodeURIComponent(m[1]);
    } catch {
      return false;
    }
    return name.split('/').every((seg) => redactor.redact(seg) === seg);
  };
  app.addHook('onSend', async (req, reply, payload) => {
    if (typeof payload !== 'string' || !String(reply.getHeader('content-type') ?? '').includes('application/json')) return payload;
    let body: unknown;
    try {
      body = JSON.parse(payload);
    } catch {
      return redactor.redact(payload);
    }
    return JSON.stringify(redactor.deep(body, { keepEmails: req.keepEmails === true, safe: safeLink }));
  });

  app.setErrorHandler((err: Error & { statusCode?: number; code?: string }, req, reply) => {
    if (err instanceof z.ZodError) {
      return reply.code(400).send({ error: 'invalid_request', issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })) });
    }
    if (err instanceof AccountError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
    if (err instanceof VerificationError) return reply.code(409).send({ error: err.code, message: err.message, account: err.account, verificationUrl: err.verification.url });
    if (err instanceof SessionError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
    if (err instanceof ArtifactError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
    if (err instanceof McpStoreError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
    if (err instanceof StoreError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
    if (err instanceof BadRequest) return reply.code(400).send({ error: 'invalid_request', message: err.message });
    if (err instanceof FileRejected) return reply.code(err.statusCode).send({ error: 'file_rejected', message: err.message });
    if (err instanceof QueueFullError) return reply.code(503).header('retry-after', '30').send({ error: 'queue_full', message: err.message });
    if (err.code === 'FST_REQ_FILE_TOO_LARGE' || err.code === 'FST_FILES_LIMIT' || err.code === 'FST_PARTS_LIMIT' || err.code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
      return reply.code(413).send({ error: 'payload_too_large', message: err.message });
    }
    const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) req.log.error({ err: { message: err.message, code: err.code } }, 'unhandled error');
    return reply.code(status).send({ error: status === 500 ? 'internal_error' : 'bad_request', message: status === 500 ? 'internal error' : err.message });
  });

  // ---- public ----
  app.get('/health', { logLevel: 'warn' }, async () => {
    const list = accounts.list();
    return {
      status: 'ok',
      agy: accounts.agyInfo(),
      accounts: { total: list.length, loggedIn: list.filter((a) => a.loggedIn === true).length },
      queue: tasks.stats(),
      sessions: sessions.stats(),
    };
  });

  // ---- authenticated ----
  app.register(async (v1) => {
    v1.addHook('onRequest', async (req, reply) => {
      // Tokens go in the Authorization header only. One sent in the URL ends up in proxy and
      // access logs, so the request is refused even if a valid header is present too.
      const q = req.query as Record<string, unknown> | undefined;
      if (q && Object.keys(q).some((k) => QUERY_SECRET.test(k))) {
        return reply.code(400).send({ error: 'token_in_query', message: 'send the token in the Authorization header, never in the URL' });
      }
      const ownerId = auth.verify(req.headers.authorization);
      const retry = limiter.hit(ownerId ?? `ip:${req.ip}`);
      if (retry > 0) return reply.code(429).header('retry-after', String(retry)).send({ error: 'rate_limited' });
      if (!ownerId) return reply.code(401).header('www-authenticate', 'Bearer').send({ error: 'unauthorized' });
      req.ownerId = ownerId;
      req.appId = auth.appOf(ownerId);
    });

    v1.post('/tasks', async (req, reply) => {
      const { fields, uploads } = await readRequest(req, cfg);
      const body = schema.parse(fields);
      const files = prepareFiles([...uploads, ...(body.files ?? []).map(decodeJsonFile)], cfg);
      const model = resolveModel(body.model, body.tier, cfg);

      const rec = await tasks.create({
        ownerId: req.ownerId,
        app: req.appId,
        prompt: body.prompt,
        files,
        model,
        effort: body.effort,
        timeoutSec: body.timeoutSec,
        mode: body.mode,
        account: body.account,
      });
      req.log.info({ taskId: rec.id, owner: req.ownerId, files: files.length, mode: rec.mode }, 'task created');

      if (body.mode === 'sync') {
        await tasks.wait(rec.id);
        return reply.code(200).send(await taskView(tasks, rec, body.inlineArtifacts, cfg));
      }
      return reply.code(202).header('location', `/v1/tasks/${rec.id}`).send(await taskView(tasks, rec, false, cfg));
    });

    v1.get<{ Querystring: { refresh?: string } }>('/accounts', async (req) => {
      req.keepEmails = true;
      const refresh = boolish.safeParse(req.query.refresh ?? false);
      if (refresh.success && refresh.data) await accounts.refresh({ recheckVerification: true });
      // Explicit field list: never spread account objects into responses.
      return {
        selection: cfg.accountSelection,
        defaultAccount: cfg.defaultAccount ?? null,
        accounts: accounts.list().map((a) => ({
          id: a.id,
          email: a.email,
          label: a.label,
          loggedIn: a.loggedIn,
          checkedAt: a.checkedAt,
          lastUsedAt: a.lastUsedAt,
          verificationRequired: a.verification !== null,
          verification: a.verification,
          ...tasks.accountLoad(a.id),
          sessions: sessions.countOn(a.id),
          login: logins.get(a.id)?.status ?? null,
        })),
      };
    });

    // ---- account sign-in over the API ----
    const accountView = (id: string) => {
      const a = accounts.get(id)!;
      return { id: a.id, email: a.email, label: a.label, loggedIn: a.loggedIn, checkedAt: a.checkedAt, verificationRequired: a.verification !== null, verification: a.verification, login: logins.get(id) };
    };
    const needAccount = (id: string) => {
      if (!accounts.get(id)) throw new AccountError(`unknown account "${id}"`, 404, 'unknown_account');
    };
    const meta = z.object({ email: z.string().trim().email().max(200).optional(), label: z.string().trim().min(1).max(200).optional() });

    v1.post('/accounts', async (req, reply) => {
      req.keepEmails = true;
      const b = meta.extend({ id: z.string() }).parse(req.body ?? {});
      if (accounts.get(b.id)) throw new AccountError(`account "${b.id}" already exists`, 409, 'account_exists');
      await accounts.create(b.id, { email: b.email, label: b.label });
      req.log.info({ account: b.id }, 'account created');
      return reply.code(201).send(accountView(b.id));
    });

    v1.get<{ Params: { id: string } }>('/accounts/:id', async (req) => {
      req.keepEmails = true;
      needAccount(req.params.id);
      return accountView(req.params.id);
    });

    v1.patch<{ Params: { id: string } }>('/accounts/:id', async (req) => {
      req.keepEmails = true;
      needAccount(req.params.id);
      const b = meta.parse(req.body ?? {});
      await accounts.writeMeta(req.params.id, b);
      return accountView(req.params.id);
    });

    v1.post<{ Params: { id: string } }>('/accounts/:id/login', async (req, reply) => {
      req.keepEmails = true;
      needAccount(req.params.id);
      const l = await logins.start(req.params.id);
      req.log.info({ account: req.params.id, status: l.status }, 'sign-in started');
      return reply.code(l.status === 'failed' ? 502 : 202).send(l);
    });

    v1.get<{ Params: { id: string } }>('/accounts/:id/login', async (req, reply) => {
      needAccount(req.params.id);
      const l = logins.get(req.params.id);
      return l ?? reply.code(404).send({ error: 'no_login', message: 'no sign-in was started for this account' });
    });

    v1.post<{ Params: { id: string } }>('/accounts/:id/login/code', async (req) => {
      req.keepEmails = true;
      needAccount(req.params.id);
      const { code } = z.object({ code: z.string().min(1).max(4096) }).parse(req.body ?? {});
      const l = await logins.submitCode(req.params.id, code);
      req.log.info({ account: req.params.id, status: l.status }, 'sign-in code submitted');
      return { ...l, account: accountView(req.params.id) };
    });

    // Import a login made elsewhere (tools/push-login.mjs): the JSON agy keeps in the keyring.
    const credential = z.object({
      token: z.object({
        access_token: z.string().min(1).max(8192),
        refresh_token: z.string().min(1).max(8192),
        token_type: z.string().max(40).optional(),
        expiry: z.string().max(64).optional(),
        expires_in: z.number().optional(),
      }),
      auth_method: z.string().max(64).optional(),
      id_token_email: z.string().max(320).optional(),
      writer_id: z.string().max(200).optional(),
    });
    v1.put<{ Params: { id: string } }>('/accounts/:id/credential', { bodyLimit: 64 * 1024 }, async (req, reply) => {
      req.keepEmails = true;
      if (!ACCOUNT_ID_RE.test(req.params.id)) throw new AccountError('invalid account id', 400, 'invalid_account_id');
      if (logins.active(req.params.id)) throw new AccountError('a sign-in is in progress for this account', 409, 'login_in_progress');
      const parsed = credential.safeParse(req.body);
      // Field paths only: never echo any part of the credential.
      if (!parsed.success) return reply.code(400).send({ error: 'invalid_credential', fields: [...new Set(parsed.error.issues.map((i) => i.path.join('.')))] });
      const r = await accounts.importCredential(req.params.id, parsed.data);
      await accounts.syncSecrets(redactor).catch(() => undefined);
      req.log.info({ account: req.params.id, loggedIn: r.loggedIn }, 'credential imported');
      if (!r.loggedIn) return reply.code(422).send({ error: 'credential_rejected', message: 'agy could not use this login (`agy models` failed); it was not kept' });
      return accountView(req.params.id);
    });

    const logout = async (req: FastifyRequest<{ Params: { id: string } }>) => {
      req.keepEmails = true;
      needAccount(req.params.id);
      logins.cancel(req.params.id);
      const removed = await accounts.removeCredential(req.params.id);
      req.log.info({ account: req.params.id }, 'account signed out');
      return { ...accountView(req.params.id), removed };
    };
    v1.delete<{ Params: { id: string } }>('/accounts/:id/credential', logout);
    v1.post<{ Params: { id: string } }>('/accounts/:id/logout', logout);

    v1.delete<{ Params: { id: string } }>('/accounts/:id/login', async (req, reply) => {
      needAccount(req.params.id);
      const l = logins.cancel(req.params.id);
      return l ?? reply.code(404).send({ error: 'no_login', message: 'no sign-in was started for this account' });
    });

    v1.get<{ Params: { id: string }; Querystring: { inline?: string } }>('/tasks/:id', async (req, reply) => {
      const rec = findTask(tasks, req.params.id, req.ownerId);
      if (!rec) return notFound(reply);
      const inline = boolish.safeParse(req.query.inline ?? false);
      return taskView(tasks, rec, inline.success && inline.data, cfg);
    });

    v1.get<{ Params: { id: string; '*': string } }>('/tasks/:id/artifacts/*', async (req, reply) => {
      const rec = findTask(tasks, req.params.id, req.ownerId);
      if (!rec) return notFound(reply);
      return sendArtifact(reply, redactor, tasks.outDir(rec.id), req.params['*'], cfg);
    });

    v1.delete<{ Params: { id: string }; Querystring: { keepFiles?: string } }>('/tasks/:id', async (req, reply) => {
      const rec = findTask(tasks, req.params.id, req.ownerId);
      if (!rec) return notFound(reply);
      const keep = boolish.safeParse(req.query.keepFiles ?? false);
      if (keep.success && keep.data) {
        const cancelled = await tasks.cancel(rec.id);
        return { id: rec.id, cancelled, deleted: false, status: rec.status };
      }
      const wasActive = rec.status === 'queued' || rec.status === 'running';
      await tasks.remove(rec.id);
      req.log.info({ taskId: rec.id, owner: req.ownerId }, 'task deleted');
      return { id: rec.id, cancelled: wasActive, deleted: true };
    });

    // ---- sessions ----
    const findSession = (req: FastifyRequest<{ Params: { id: string } }>) => (isTaskId(req.params.id) ? sessions.get(req.params.id, req.ownerId) : undefined);

    v1.post('/sessions', async (req, reply) => {
      const { fields, uploads } = await readRequest(req, cfg);
      const body = sSchema.parse(fields);
      const files = prepareFiles([...uploads, ...(body.files ?? []).map(decodeJsonFile)], cfg);
      if (files.length > 0 && !body.text) throw new BadRequest('files need a first message ("text")');
      const s = await sessions.create({ ownerId: req.ownerId, app: req.appId, account: body.account, model: resolveModel(body.model, body.tier, cfg), effort: body.effort });
      req.log.info({ sessionId: s.id, owner: req.ownerId, account: s.account }, 'session created');
      const first = body.text ? await s.send(body.text, files, 'queue', body.timeoutSec) : null;
      return reply.code(201).header('location', s.base).send({ ...s.view(), firstMessage: first, links: links(s) });
    });

    v1.get('/sessions', async (req) => ({ sessions: sessions.list(req.ownerId).map((s) => s.view()) }));

    // Models a caller may pick (agy's list, narrowed by AGY_ALLOWED_MODELS when set).
    v1.get('/models', async () => {
      const all = await accounts.models();
      const models = cfg.allowedModels.length > 0 ? all.filter((m) => cfg.allowedModels.includes(m.id)) : all;
      return { models, defaultModel: cfg.defaultModel ?? null, tiers: cfg.tierModels };
    });

    v1.get<{ Params: { id: string } }>('/sessions/:id', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      return { ...s.view(), artifacts: await s.artifacts(), links: links(s) };
    });

    v1.delete<{ Params: { id: string }; Querystring: { deleteFiles?: string } }>('/sessions/:id', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      const del = boolish.safeParse(req.query.deleteFiles ?? false);
      const deleteFiles = del.success && del.data;
      await s.close('closed_by_client', deleteFiles);
      req.log.info({ sessionId: s.id, owner: req.ownerId, deleteFiles }, 'session closed');
      return { id: s.id, closed: true, filesDeleted: deleteFiles, folder: deleteFiles ? null : s.view().folder };
    });

    // ---- file store: the caller's own app folder only ----
    /** True when the target is, contains, or lies inside a folder a running task / open session uses. */
    const inUse = async (target: string) => {
      for (const d of [...tasks.activeDirs(), ...sessions.dirs()]) {
        const real = await realpath(d).catch(() => path.resolve(d));
        const a = path.relative(target, real);
        const b = path.relative(real, target);
        if (!a.startsWith('..') && !path.isAbsolute(a)) return true;
        if (!b.startsWith('..') && !path.isAbsolute(b)) return true;
      }
      return false;
    };

    /** A folder: JSON listing. A file: its content (text redacted, as for artifacts). */
    v1.get<{ Querystring: { path?: string } }>('/files', async (req, reply) => {
      const rel = (req.query.path ?? '').trim();
      const listing = await store.list(req.appId, rel);
      if (listing) {
        const usage = await store.usage(req.appId);
        return { app: req.appId, path: listing.path, entries: listing.entries, usage: { bytes: usage, maxBytes: cfg.filesMaxBytesPerApp } };
      }
      const base = await store.resolve(req.appId, '');
      if (!base) return notFound(reply);
      return sendArtifact(reply, redactor, base, rel.replace(/^\/+/, ''), cfg);
    });

    v1.delete<{ Querystring: { path?: string } }>('/files', async (req, reply) => {
      const rel = (req.query.path ?? '').trim().replace(/^\/+|\/+$/g, '');
      if (!rel) throw new BadRequest('path is required (the app folder itself cannot be deleted)');
      const target = await store.resolve(req.appId, rel);
      if (!target) return notFound(reply);
      if (await inUse(target)) return reply.code(409).send({ error: 'in_use', message: 'a running task or an open session uses this folder' });
      await rm(target, { recursive: true, force: true });
      store.forget(req.appId);
      req.log.info({ owner: req.ownerId, app: req.appId, path: rel }, 'files deleted');
      return { path: rel, deleted: true };
    });

    // Library: reference files of this app. Every run sees them read-only as ./library/.
    v1.get('/library', async (req) => {
      const listing = await store.list(req.appId, 'library');
      return { app: req.appId, entries: listing?.entries.filter((e) => e.type === 'file') ?? [] };
    });

    v1.get<{ Params: { name: string } }>('/library/:name', async (req, reply) => {
      if (!LIB_NAME.test(req.params.name)) return notFound(reply);
      await mkdir(store.libraryDir(req.appId), { recursive: true });
      return sendArtifact(reply, redactor, store.libraryDir(req.appId), req.params.name, cfg);
    });

    v1.delete<{ Params: { name: string } }>('/library/:name', async (req, reply) => {
      if (!LIB_NAME.test(req.params.name)) return notFound(reply);
      const file = await store.resolve(req.appId, `library/${req.params.name}`);
      if (!file) return notFound(reply);
      await rm(file, { force: true });
      store.forget(req.appId);
      return { name: req.params.name, deleted: true };
    });

    // Raw body upload: PUT /v1/library/<name> with the file as the body (any content type).
    v1.register(async (lib) => {
      lib.removeAllContentTypeParsers();
      lib.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: cfg.maxFileBytes }, (_req, body, done) => done(null, body));
      lib.put<{ Params: { name: string }; Body: Buffer }>('/library/:name', { bodyLimit: cfg.maxFileBytes }, async (req, reply) => {
        if (!LIB_NAME.test(req.params.name)) throw new BadRequest('library names: letters, digits, ".", "_" and "-", with an extension (max 120 characters)');
        const data = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        if (data.length === 0) throw new BadRequest('empty body');
        const mime = validateInputFile(req.params.name, req.headers['content-type'], data);
        await store.assertQuota(req.appId, data.length);
        const dir = store.libraryDir(req.appId);
        await mkdir(dir, { recursive: true });
        const file = await store.resolve(req.appId, `library/${req.params.name}`, { mustExist: false });
        if (!file) throw new BadRequest('invalid library path');
        const existed = await stat(file).then(() => true).catch(() => false);
        await writeFile(file, data);
        store.forget(req.appId);
        req.log.info({ owner: req.ownerId, app: req.appId, name: req.params.name, size: data.length }, 'library file stored');
        return reply.code(existed ? 200 : 201).send({ name: req.params.name, mime, size: data.length, replaced: existed });
      });
    });

    v1.post<{ Params: { id: string } }>('/sessions/:id/messages', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      const { fields, uploads } = await readRequest(req, cfg);
      const body = mSchema.parse(fields);
      const files = prepareFiles([...uploads, ...(body.files ?? []).map(decodeJsonFile)], cfg);
      return reply.code(202).send(await s.send(body.text, files, body.onBusy, body.timeoutSec));
    });

    v1.post<{ Params: { id: string }; Body: unknown }>('/sessions/:id/stop', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      const b = z.object({ clearQueue: boolish.default(false) }).parse(req.body ?? {});
      return s.stop(b.clearQueue);
    });

    v1.get<{ Params: { id: string; '*': string } }>('/sessions/:id/artifacts/*', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      return sendArtifact(reply, redactor, s.outDir, req.params['*'], cfg);
    });

    // Server-Sent Events, for callers that cannot use WebSocket. Send messages with POST .../messages.
    v1.get<{ Params: { id: string }; Querystring: { after?: string } }>('/sessions/:id/events', async (req, reply) => {
      const s = findSession(req);
      if (!s) return notFound(reply);
      if (!originAllowed(req, cfg)) return reply.code(403).send({ error: 'origin_not_allowed' });
      const after = lastEventId(req);
      reply.hijack();
      const res = reply.raw;
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'x-accel-buffering': 'no', connection: 'keep-alive' });
      res.write(`retry: 2000\n\n`);
      let closed = false;
      const end = () => {
        if (closed) return;
        closed = true;
        clearInterval(beat);
        detach();
        res.end();
      };
      const write = (ev: SessionEvent | Control) => {
        if (closed) return;
        const id = 'id' in ev && typeof ev.id === 'number' ? `id: ${ev.id}\n` : '';
        res.write(`${id}event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
        // Slow consumer: drop the stream; the client resumes with Last-Event-ID.
        if (res.writableLength > cfg.streamMaxBufferedBytes) end();
        if (ev.type === 'status' && (ev.data as { state?: string }).state === 'closed') end();
      };
      const detach = replayAndFollow(s, after, write);
      const beat = setInterval(() => res.write(': ping\n\n'), cfg.wsHeartbeatMs);
      beat.unref();
      req.raw.on('close', end);
      if (s.closed) end();
    });

    // WebSocket: send messages, stop turns and receive the same events as SSE, on one connection.
    // Checked before the upgrade, so a refused client gets a plain HTTP status.
    const wsGuard = async (req: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) => {
      if (!findSession(req)) return notFound(reply);
      if (!originAllowed(req, cfg)) return reply.code(403).send({ error: 'origin_not_allowed' });
    };
    v1.get<{ Params: { id: string }; Querystring: { after?: string } }>('/sessions/:id/ws', { websocket: true, preHandler: wsGuard }, (socket: WebSocket, req) => {
      const s = findSession(req);
      if (!s) {
        socket.close(4404, 'not found');
        return;
      }
      let alive = true;
      let closed = false;
      const send = (ev: SessionEvent | Control) => {
        if (closed) return;
        socket.send(JSON.stringify(ev));
        if (socket.bufferedAmount > cfg.streamMaxBufferedBytes) {
          closed = true;
          socket.close(1013, 'slow consumer: reconnect with ?after=<last id>');
        }
        if (ev.type === 'status' && (ev.data as { state?: string }).state === 'closed') {
          closed = true;
          socket.close(1000, 'session closed');
        }
      };
      const reply = (requestId: string | undefined, ok: boolean, body: object) =>
        send({ v: EVENT_VERSION, type: 'reply', requestId: requestId ?? null, ok, ...(ok ? { result: body } : { error: body }) });
      const detach = replayAndFollow(s, lastEventId(req), send);
      const beat = setInterval(() => {
        if (!alive) return socket.terminate();
        alive = false;
        socket.ping();
      }, cfg.wsHeartbeatMs);
      socket.on('pong', () => (alive = true));
      socket.on('close', () => {
        closed = true;
        clearInterval(beat);
        detach();
      });
      socket.on('message', (raw, isBinary) => {
        alive = true;
        void (async () => {
          let cmd: z.infer<typeof wsSchema>;
          let rid: string | undefined;
          try {
            if (isBinary) throw new BadRequest('binary frames are not accepted');
            const json = JSON.parse(String(raw)) as { requestId?: unknown };
            if (typeof json?.requestId === 'string') rid = json.requestId.slice(0, 100);
            cmd = wsSchema.parse(json);
          } catch (err) {
            return reply(rid, false, { code: 'invalid_request', message: err instanceof z.ZodError ? err.issues.map((i) => i.message).join('; ') : 'expected a JSON command' });
          }
          if (limiter.hit(req.ownerId) > 0) return reply(cmd.requestId, false, { code: 'rate_limited', message: 'too many requests' });
          try {
            if (cmd.type === 'ping') return reply(cmd.requestId, true, { pong: true, lastEventId: s.events.lastId });
            if (cmd.type === 'stop') return reply(cmd.requestId, true, s.stop(cmd.clearQueue));
            return reply(cmd.requestId, true, await s.send(cmd.text, [], cmd.onBusy, cmd.timeoutSec));
          } catch (err) {
            const e = err as { code?: unknown; message: string };
            return reply(cmd.requestId, false, { code: typeof e.code === 'string' ? e.code : 'error', message: redactor.redact(e.message) });
          }
        })();
      });
      if (s.closed) send({ v: EVENT_VERSION, type: 'reply', requestId: null, ok: false, error: { code: 'session_closed', message: 'session is closed' } });
    });
  }, { prefix: '/v1' });

  // ---- admin (protected by AGY_ADMIN_TOKENS; app tokens are always rejected) ----
  app.register(async (admin) => {
    admin.addHook('onRequest', async (req, reply) => {
      const q = req.query as Record<string, unknown> | undefined;
      if (q && Object.keys(q).some((k) => QUERY_SECRET.test(k))) {
        return reply.code(400).send({ error: 'token_in_query', message: 'send the token in the Authorization header, never in the URL' });
      }
      const adminId = adminAuth.verify(req.headers.authorization);
      if (adminId) {
        const retry = limiter.hit(`admin:${adminId}`);
        if (retry > 0) return reply.code(429).header('retry-after', String(retry)).send({ error: 'rate_limited' });
        req.ownerId = adminId;
        return;
      }
      const appOwner = auth.verify(req.headers.authorization);
      if (appOwner) {
        const retry = limiter.hit(appOwner);
        if (retry > 0) return reply.code(429).header('retry-after', String(retry)).send({ error: 'rate_limited' });
        return reply.code(403).send({ error: 'forbidden', message: 'admin token required; app tokens cannot access admin routes' });
      }
      const retry = limiter.hit(`ip:${req.ip}`);
      if (retry > 0) return reply.code(429).header('retry-after', String(retry)).send({ error: 'rate_limited' });
      return reply.code(401).header('www-authenticate', 'Bearer').send({ error: 'unauthorized' });
    });

    admin.get('/mcp-servers', async () => ({ servers: mcpStore.list() }));

    admin.get<{ Params: { name: string } }>('/mcp-servers/:name', async (req, reply) => {
      const server = mcpStore.get(req.params.name);
      if (!server) return notFound(reply);
      return { server };
    });

    admin.post('/mcp-servers', async (req, reply) => {
      const server = await mcpStore.add(req.body);
      req.log.info({ mcpServer: server.name, type: server.type }, 'mcp server added');
      return reply.code(201).header('location', `/v1/admin/mcp-servers/${server.name}`).send({ server });
    });

    admin.patch<{ Params: { name: string } }>('/mcp-servers/:name', async (req) => {
      const server = await mcpStore.update(req.params.name, req.body, false);
      req.log.info({ mcpServer: server.name, type: server.type }, 'mcp server updated');
      return { server };
    });

    admin.put<{ Params: { name: string } }>('/mcp-servers/:name', async (req) => {
      const server = await mcpStore.update(req.params.name, req.body, true);
      req.log.info({ mcpServer: server.name, type: server.type }, 'mcp server replaced');
      return { server };
    });

    admin.delete<{ Params: { name: string } }>('/mcp-servers/:name', async (req) => {
      await mcpStore.remove(req.params.name);
      req.log.info({ mcpServer: req.params.name }, 'mcp server removed');
      return { name: req.params.name, deleted: true };
    });

    admin.post('/mcp-servers/test', async (req) => {
      const result = await mcpStore.testConnect(req.body);
      req.log.info({ mcpServer: result.name, ok: result.ok, latencyMs: result.latencyMs }, 'mcp server tested');
      return result;
    });

    admin.post<{ Params: { name: string } }>('/mcp-servers/:name/test', async (req) => {
      const result = await mcpStore.testConnect(req.params.name);
      req.log.info({ mcpServer: result.name, ok: result.ok, latencyMs: result.latencyMs }, 'mcp server tested');
      return result;
    });
  }, { prefix: '/v1/admin' });

  return app;
}

/** Frames that are not part of the session's event log (no id). */
type Control = { v: number; type: 'reply' | 'gap'; [k: string]: unknown };

/** Sends buffered events after `after`, then live ones. Synchronous, so nothing can slip between. */
function replayAndFollow(s: Session, after: number | null, send: (ev: SessionEvent | Control) => void): () => void {
  let last = after ?? 0;
  if (after !== null) {
    const { events, gap } = s.events.since(after);
    if (gap) send({ v: EVENT_VERSION, type: 'gap', requestedAfter: after, oldestId: s.events.oldestId, lastId: s.events.lastId });
    for (const ev of events) {
      send(ev);
      last = ev.id;
    }
  } else {
    last = s.events.lastId;
  }
  return s.attach((ev) => {
    if (ev.id > last) {
      last = ev.id;
      send(ev);
    }
  });
}

function lastEventId(req: FastifyRequest<{ Querystring: { after?: string } }>): number | null {
  const raw = (req.headers['last-event-id'] as string | undefined) ?? req.query.after;
  if (raw === undefined || raw === '') return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 ? n : null;
}

/** Server-to-server callers send no Origin. A browser does; it must be on WS_ALLOWED_ORIGINS. */
function originAllowed(req: FastifyRequest, cfg: Config): boolean {
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  return cfg.wsAllowedOrigins.includes(origin.toLowerCase());
}

const links = (s: Session) => ({ self: s.base, events: `${s.base}/events`, ws: `${s.base}/ws`, messages: `${s.base}/messages`, stop: `${s.base}/stop` });

function notFound(reply: FastifyReply) {
  return reply.code(404).send({ error: 'not_found' });
}

function findTask(tasks: TaskManager, id: string, ownerId: string): TaskRecord | undefined {
  return isTaskId(id) ? tasks.get(id, ownerId) : undefined;
}

async function sendArtifact(reply: FastifyReply, redactor: Redactor, outDir: string, ref: string, cfg: Config) {
  const a = await readArtifact(redactor, outDir, ref, { maxBytes: cfg.artifactMaxBytes, maxTextBytes: cfg.artifactMaxTextBytes });
  if (!a) return notFound(reply);
  return reply
    .header('content-type', a.mime)
    .header('content-length', String(a.data.length))
    .header('content-disposition', `attachment; filename="${a.filename}"`)
    .header('x-content-type-options', 'nosniff')
    .header('content-security-policy', "default-src 'none'; sandbox")
    .send(a.data);
}

async function readRequest(req: FastifyRequest, cfg: Config): Promise<{ fields: Record<string, unknown>; uploads: RawUpload[] }> {
  if (!req.isMultipart()) {
    if (typeof req.body !== 'object' || req.body === null) throw new BadRequest('expected a JSON object or multipart/form-data');
    return { fields: req.body as Record<string, unknown>, uploads: [] };
  }
  const fields: Record<string, unknown> = {};
  const uploads: RawUpload[] = [];
  let total = 0;
  for await (const part of req.parts()) {
    if (part.type === 'file') {
      if (part.fieldname !== 'files' && part.fieldname !== 'files[]' && part.fieldname !== 'file') {
        await part.toBuffer().catch(() => undefined);
        throw new FileRejected(`unexpected file field "${part.fieldname}" (use "files")`, 400);
      }
      const data = await part.toBuffer();
      total += data.length;
      if (total > cfg.maxRequestBytes) throw Object.assign(new Error('request exceeds MAX_REQUEST_BYTES'), { code: 'FST_REQ_FILE_TOO_LARGE' });
      uploads.push({ name: part.filename, mime: part.mimetype, data });
    } else if (part.fieldname !== 'files') {
      fields[part.fieldname] = part.value;
    }
  }
  return { fields, uploads };
}

function decodeJsonFile(f: { name: string; mime?: string; contentBase64: string }): RawUpload {
  const b64 = f.contentBase64.replace(/^data:[^,]*,/, '').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(b64)) throw new FileRejected(`"${f.name}" is not valid base64`, 400);
  return { name: f.name, mime: f.mime, data: Buffer.from(b64, 'base64') };
}

function prepareFiles(uploads: RawUpload[], cfg: Config): InputFile[] {
  if (uploads.length > cfg.maxFiles) throw Object.assign(new Error(`at most ${cfg.maxFiles} files`), { code: 'FST_FILES_LIMIT' });
  let total = 0;
  const taken = new Set<string>();
  return uploads.map((u, i) => {
    if (u.data.length === 0) throw new FileRejected(`"${sanitizeFilename(u.name)}" is empty`, 400);
    if (u.data.length > cfg.maxFileBytes) throw Object.assign(new Error('file exceeds MAX_FILE_BYTES'), { code: 'FST_REQ_FILE_TOO_LARGE' });
    total += u.data.length;
    if (total > cfg.maxRequestBytes) throw Object.assign(new Error('request exceeds MAX_REQUEST_BYTES'), { code: 'FST_REQ_FILE_TOO_LARGE' });
    const name = uniqueName(sanitizeFilename(u.name, `file-${i + 1}`), taken);
    taken.add(name.toLowerCase());
    const mime = validateInputFile(name, u.mime, u.data);
    return { name, mime, data: u.data };
  });
}

function resolveModel(model: string | undefined, tier: string | undefined, cfg: Config): string | undefined {
  if (tier) {
    const m = cfg.tierModels[tier];
    if (!m) throw new BadRequest(`unknown tier "${tier}"; configured: ${Object.keys(cfg.tierModels).join(', ') || 'none'}`);
    return m;
  }
  if (model && cfg.allowedModels.length > 0 && !cfg.allowedModels.includes(model)) {
    throw new BadRequest(`model "${model}" is not allowed`);
  }
  return model;
}

async function taskView(tasks: TaskManager, rec: TaskRecord, inline: boolean, cfg: Config) {
  const finished = rec.status !== 'queued' && rec.status !== 'running';
  const list = await tasks.artifacts(rec.id);
  let budget = cfg.inlineArtifactMaxBytes;
  if (inline && finished) {
    for (const a of list) {
      if (a.size > budget) continue;
      const got = await readArtifact(tasks.redactor, tasks.outDir(rec.id), a.ref, { maxBytes: budget, maxTextBytes: cfg.artifactMaxTextBytes }).catch(() => null);
      if (!got) continue;
      a.base64 = got.data.toString('base64');
      budget -= got.data.length;
    }
  }
  const { ownerId: _owner, ...pub } = rec;
  return { ...pub, artifacts: list };
}
