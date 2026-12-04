/** Helpers the check files share. */
import { readAgentDocument, type KeyEntry } from '@agnt-sdk/simon-protocol';
import { check, poll, type CheckSpec, type T } from '../harness.ts';
import { Prerequisite, type Ctx } from '../context.ts';
import type { TargetAgent } from '../agent.ts';

/**
 * The ML-DSA algorithms, each with checks of its own: the suffix of those checks' ids (ML-DSA-65's as first
 * named), and whether a server may leave it out (spec section 2.3).
 */
export const ML_DSA_CHECKS = [
  { alg: 'ml-dsa-65', id: 'ml-dsa', optional: true },
  { alg: 'ml-dsa-87', id: 'ml-dsa-87', optional: false },
] as const;

type MlDsaCheck = (typeof ML_DSA_CHECKS)[number];

/** The servers a check of `c` holds on: every one for a required algorithm, else those that advertise it. */
export const serversFor = (c: MlDsaCheck) => (c.optional ? `a server that advertises ${c.alg}` : 'every server');

/**
 * An agent with a `c.alg` key. For a required algorithm a refused registration is a failure, not a skip, once an
 * `ed25519` agent shows the server registers agents at all.
 */
export async function mlDsaAgent(t: T, ctx: Ctx, c: MlDsaCheck): Promise<TargetAgent> {
  try {
    return await ctx.agent(c.alg, c.alg);
  } catch (e) {
    if (c.optional || !(e instanceof Prerequisite)) throw e;
    await ctx.agent('ed25519-baseline');
    return t.fail(`an agent with an ${c.alg} key could not register: ${e.message}`);
  }
}

/** Skip the check when its algorithm is optional and the server does not advertise it. */
export async function requireAdvertised(t: T, ctx: Ctx, c: MlDsaCheck) {
  if (c.optional && !(await ctx.serverDoc()).doc.algorithms.includes(c.alg))
    t.skip(`the server does not advertise ${c.alg}, which is optional`);
}

/** Declare a check that gets the shared context. */
export const def = (spec: CheckSpec, run: (t: T, ctx: Ctx) => Promise<void>) => check<Ctx>(spec, run);

/** The agent document of `address` on the server, as section 4 reads it (null when unreadable). */
export async function agentDocument(t: T, ctx: Ctx, address: string, label = 'agent document') {
  const { doc } = await ctx.serverDoc();
  const res = await t.http({ method: 'GET', origin: ctx.origin, target: `/simon/agents/${address}` }, { label });
  const read = res.status === 200 ? readAgentDocument(res.bytes, address, doc.keys, new Date(ctx.now())) : null;
  return { res, read };
}

export interface SyncEntry {
  id: string;
  message: Record<string, any>;
  carrier: string;
  claims: Record<string, any>[];
  signedClaims?: { claims: Record<string, any>[]; signature: string };
  receivedAt: string;
}

/** Read retained messages from sync (up to 2000 entries), following opaque tokens. */
export async function readSync(t: T, a: TargetAgent, label = 'sync'): Promise<SyncEntry[]> {
  const out: SyncEntry[] = [];
  let since: string | undefined;
  for (let page = 0; page < 10; page++) {
    const res = await a.sync(t, `limit=200${since === undefined ? '' : `&since=${encodeURIComponent(since)}`}`, label);
    t.status(res, 200, 'reading sync');
    const b = res.json;
    t.assert(Array.isArray(b?.messages), `the sync answer has no messages array: ${res.text.slice(0, 200)}`);
    t.assert(typeof b.token === 'string' && b.token.length > 0, 'sync has no opaque token');
    t.assert(typeof b.more === 'boolean', 'sync has no boolean more');
    out.push(...b.messages);
    if (!b.more) return out;
    t.assert(b.token !== since, 'sync reports more without moving its token');
    since = b.token;
  }
  t.fail('sync still reports more after 2000 entries; refusing to return a truncated stream');
}

/** Wait until a message with this id is in the agent's sync stream; the entry, or undefined. Shows the last read. */
export async function awaitSync(t: T, a: TargetAgent, id: string, ms: number) {
  const s = t.scratch();
  try {
    return await poll(
      async () => (await readSync(s, a, `sync, looking for ${id.slice(0, 12)}`)).find(e => e.id === id),
      ms,
      500,
    );
  } finally {
    t.adopt(s.exchanges.slice(-1));
  }
}

/** Whether a key entry lists this token. */
export const lists = (keys: readonly KeyEntry[] | undefined, token: string) => !!keys?.some(k => k.key === token);
