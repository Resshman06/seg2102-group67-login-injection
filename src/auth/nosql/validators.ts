import { z } from 'zod';

/** Request-level schema for login payloads (application-layer schema validation). */
export const loginSchema = z
  .object({
    username: z.string().regex(/^[a-zA-Z0-9_.-]{3,32}$/, 'invalid username format'),
    password: z.string().min(1).max(128),
  })
  .strict(); // reject unknown keys

export type LoginPayload = z.infer<typeof loginSchema>;
