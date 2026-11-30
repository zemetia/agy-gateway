import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import multipart from '@fastify/multipart';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { z } from 'zod';
import { AccountError, type AccountRegistry } from './accounts.js';
import { RateLimiter, TokenAuth } from './auth.js';
import type { Config } from './config.js';
import { FileRejected, resolveInside, sanitizeFilename, uniqueName, validateInputFile, type ArtifactInfo } from './files.js';
import { isTaskId, QueueFullError, TaskManager, type InputFile, type TaskRecord } from './tasks.js';

declare module 'fastify' {
  interface FastifyRequest {
    ownerId: string;
  }
}

export type AppDeps = { cfg: Config; tasks: TaskManager; accounts: AccountRegistry };

const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const boolish = z.preprocess((v) => (typeof v === 'string' ? ['1', 'true', 'yes', 'on'].includes(v.toLowerCase()) : v), z.boolean());

function taskSchema(cfg: Config) {
  return z
    .object({
      prompt: z.string().trim().min(1, 'prompt is required').max(cfg.maxPromptChars),
      model: z.string().regex(MODEL_RE, 'invalid model id').optional(),
      tier: z.string().regex(/^[a-z0-9-]{1,32}$/, 'invalid tier').optional(),
      effort: z.enum(['low', 'medium', 'high', 'xhigh', 'max']).optional(),
      timeoutSec: z.coerce.number().int().min(5).max(cfg.maxTimeoutSec).optional(),
      mode: z.enum(['sync', 'async']).default('async'),
      account: z.string().trim().min(1).max(200).optional(),
      inlineArtifacts: boolish.default(false),
      files: z
        .array(
          z.object({
            name: z.string().min(1).max(255),
            mime: z.string().max(200).optional(),
            contentBase64: z.string().min(1),
          }),
        )
        .max(cfg.maxFiles)
        .optional(),
    })
    .refine((b) => !(b.model && b.tier), { message: 'use either model or tier, not both' });
}

class BadRequest extends Error {}

type RawUpload = { name: string; mime: string | undefined; data: Buffer };

export async function buildApp({ cfg, tasks, accounts }: AppDeps): Promise<FastifyInstance> {
  const app = Fastify({
    logger:
      cfg.logLevel === 'silent'
        ? false
        : { level: cfg.logLevel, redact: { paths: ['req.headers.authorization', 'req.headers.cookie'], censor: '[redacted]' } },
    bodyLimit: Math.ceil(cfg.maxRequestBytes * 1.37) + cfg.maxPromptChars * 4 + 64 * 1024,
    trustProxy: false,
    disableRequestLogging: false,
  });

  const auth = new TokenAuth(cfg.tokens);
  const limiter = new RateLimiter(cfg.rateLimitPerMin);
  const pruneTimer = setInterval(() => limiter.prune(), 60_000);
  pruneTimer.unref();
  app.addHook('onClose', async () => clearInterval(pruneTimer));
  const schema = taskSchema(cfg);

  await app.register(multipart, {
    limits: {
      fileSize: cfg.maxFileBytes,
      files: cfg.maxFiles,
      fields: 20,
      fieldSize: cfg.maxPromptChars * 4 + 1024,
      parts: cfg.maxFiles + 20,
    },
  });

  app.setErrorHandler((err: Error & { statusCode?: number; code?: string }, req, reply) => {
    if (err instanceof z.ZodError) {
      return reply.code(400).send({ error: 'invalid_request', issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })) });
    }
    if (err instanceof AccountError) return reply.code(err.statusCode).send({ error: err.code, message: err.message });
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
  app.get('/health', async () => {
    const list = accounts.list();
    return {
      status: 'ok',
      agy: accounts.agyInfo(),
      accounts: { total: list.length, loggedIn: list.filter((a) => a.loggedIn === true).length },
      queue: tasks.stats(),
    };
  });

  // ---- authenticated ----
  app.register(async (v1) => {
    v1.addHook('onRequest', async (req, reply) => {
      const ownerId = auth.verify(req.headers.authorization);
      const retry = limiter.hit(ownerId ?? `ip:${req.ip}`);
      if (retry > 0) return reply.code(429).header('retry-after', String(retry)).send({ error: 'rate_limited' });
      if (!ownerId) return reply.code(401).header('www-authenticate', 'Bearer').send({ error: 'unauthorized' });
      req.ownerId = ownerId;
    });

    v1.post('/tasks', async (req, reply) => {
      const { fields, uploads } = await readTaskRequest(req, cfg);
      const body = schema.parse(fields);
      const allUploads = [...uploads, ...(body.files ?? []).map(decodeJsonFile)];
      const files = prepareFiles(allUploads, cfg);
      const model = resolveModel(body.model, body.tier, cfg);

      const rec = await tasks.create({
        ownerId: req.ownerId,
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
        return reply.code(200).send(await view(tasks, rec, body.inlineArtifacts, cfg));
      }
      return reply.code(202).header('location', `/v1/tasks/${rec.id}`).send(await view(tasks, rec, false, cfg));
    });

    v1.get<{ Querystring: { refresh?: string } }>('/accounts', async (req) => {
      const refresh = boolish.safeParse(req.query.refresh ?? false);
      if (refresh.success && refresh.data) await accounts.refresh();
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
          ...tasks.accountLoad(a.id),
        })),
      };
    });

    v1.get<{ Params: { id: string }; Querystring: { inline?: string } }>('/tasks/:id', async (req, reply) => {
      const rec = findTask(tasks, req.params.id, req.ownerId);
      if (!rec) return notFound(reply);
      const inline = boolish.safeParse(req.query.inline ?? false);
      return view(tasks, rec, inline.success && inline.data, cfg);
    });

    v1.get<{ Params: { id: string; '*': string } }>('/tasks/:id/artifacts/*', async (req, reply) => {
      const rec = findTask(tasks, req.params.id, req.ownerId);
      if (!rec) return notFound(reply);
      const name = req.params['*'];
      const file = await resolveInside(tasks.outDir(rec.id), name);
      if (!file) return notFound(reply);
      const info = (await tasks.artifacts(rec.id)).find((a) => a.name === name);
      if (!info) return notFound(reply);
      const filename = name.split('/').pop()!;
      return reply
        .header('content-type', info.mime)
        .header('content-length', String(info.size))
        .header('content-disposition', `attachment; filename="${sanitizeFilename(filename)}"`)
        .header('x-content-type-options', 'nosniff')
        .header('content-security-policy', "default-src 'none'; sandbox")
        .send(createReadStream(file));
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
  }, { prefix: '/v1' });

  return app;
}

function notFound(reply: FastifyReply) {
  return reply.code(404).send({ error: 'not_found' });
}

function findTask(tasks: TaskManager, id: string, ownerId: string): TaskRecord | undefined {
  return isTaskId(id) ? tasks.get(id, ownerId) : undefined;
}

async function readTaskRequest(req: FastifyRequest, cfg: Config): Promise<{ fields: Record<string, unknown>; uploads: RawUpload[] }> {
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

async function view(tasks: TaskManager, rec: TaskRecord, inline: boolean, cfg: Config) {
  const finished = rec.status !== 'queued' && rec.status !== 'running';
  const list: (ArtifactInfo & { url: string; base64?: string })[] = [];
  let budget = cfg.inlineArtifactMaxBytes;
  for (const a of await tasks.artifacts(rec.id)) {
    const url = `/v1/tasks/${rec.id}/artifacts/${a.name.split('/').map(encodeURIComponent).join('/')}`;
    const item: ArtifactInfo & { url: string; base64?: string } = { ...a, url };
    if (inline && finished && a.size <= budget) {
      const file = await resolveInside(tasks.outDir(rec.id), a.name);
      if (file) {
        item.base64 = (await readFile(file)).toString('base64');
        budget -= a.size;
      }
    }
    list.push(item);
  }
  const { ownerId: _owner, ...pub } = rec;
  return { ...pub, artifacts: list };
}
