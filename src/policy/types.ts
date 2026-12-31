import { z } from 'zod';

const level = z.enum(['error', 'warning', 'note', 'pass']);
const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'expected YYYY-MM-DD');

export const MatchSchema = z
  .object({
    quantum: z.array(z.enum(['vulnerable', 'resistant', 'reduced', 'hybrid', 'unknown'])).optional(),
    classical: z.array(z.enum(['broken', 'weak', 'acceptable', 'unknown'])).optional(),
    purpose: z.array(z.string()).optional(),
    notPurpose: z.array(z.string()).optional(),
    primitive: z.array(z.string()).optional(),
    notPrimitive: z.array(z.string()).optional(),
    algorithm: z.array(z.string()).optional(),
    /** Matches only when the algorithm is known and is not one of these. */
    notAlgorithm: z.array(z.string()).optional(),
    ruleId: z.array(z.string()).optional(),
    notRuleId: z.array(z.string()).optional(),
    parameterSet: z.array(z.string()).optional(),
    hash: z.array(z.string()).optional(),
    /** Matches only when the hash is known and is not one of these. */
    notHash: z.array(z.string()).optional(),
    keySizeBelow: z.number().int().positive().optional(),
    /** Matches unless the key size is known to be below this. An unknown size still matches. */
    notKeySizeBelow: z.number().int().positive().optional(),
    curve: z.array(z.string()).optional(),
    /** Matches unless the curve is known to be one of these. An unknown curve still matches. */
    exceptCurve: z.array(z.string()).optional(),
    /** Matches only when the curve is known and is not one of these. */
    notCurve: z.array(z.string()).optional(),
    /** Matches only when a minimum TLS version is configured and is below this one (e.g. TLSv1.3). */
    tlsMinVersionBelow: z.enum(['TLSv1.1', 'TLSv1.2', 'TLSv1.3']).optional(),
    unresolved: z.boolean().optional(),
    scope: z.array(z.enum(['production', 'test', 'example', 'vendored'])).optional(),
  })
  .strict();

export const PolicyRuleSchema = z
  .object({
    id: z.string().min(1).max(80),
    title: z.string().min(1).max(200),
    match: MatchSchema,
    level: level.optional(),
    phases: z
      .object({
        deprecatedAfter: isoDate.optional(),
        disallowedAfter: isoDate.optional(),
        levels: z.object({ before: level, deprecated: level, disallowed: level }).strict(),
      })
      .strict()
      .optional(),
    /** Highest level for a call that only processes existing data (verify, decrypt): NIST calls this legacy use. */
    legacyLevel: level.optional(),
    message: z.string().min(1).max(500),
    reference: z.object({ title: z.string(), url: z.string().url(), status: z.enum(['final', 'draft', 'guidance']).optional() }).optional(),
  })
  .strict()
  .refine((r) => r.level !== undefined || r.phases !== undefined, 'a rule needs a level or phases');

export const PolicyPackSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9.-]*$/),
    version: z.string().min(1),
    title: z.string().min(1),
    description: z.string(),
    scope: z.string(),
    /** The pack that replaces this one, when its source has been superseded. */
    supersededBy: z.string().optional(),
    source: z.object({ title: z.string(), url: z.string().url(), verification: z.enum(['primary', 'secondary', 'none']), retrieved: isoDate, notes: z.string().optional() }).strict(),
    rules: z.array(PolicyRuleSchema).min(1),
  })
  .strict();

export type PolicyPack = z.infer<typeof PolicyPackSchema>;
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;
export type Match = z.infer<typeof MatchSchema>;
