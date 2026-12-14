import { type DoorTool, Refusal } from "../src/index.ts";

/** The six tools every port's test serves, so one set of door vectors fits all of them (SPEC.md section 9). */
export const TOOLS: Record<string, DoorTool> = {
  echo: {
    description: "Gives back what it was given.",
    input: { type: "object", properties: { text: { type: "string" } } },
    run: (args, ctx) => ({ echo: args, for: ctx.user ? ctx.user.id : "team" }),
  },
  whoami: { description: "Says who the call is for.", who: "user", run: (_args, ctx) => ({ user: ctx.user }) },
  stats: { description: "Numbers for the business.", who: "team", run: () => ({ orders: 3 }) },
  refuse: {
    description: "Always refuses.",
    run: () => {
      throw new Refusal("No order by that number.");
    },
  },
  boom: {
    description: "Always breaks.",
    run: () => {
      throw new Error("database password is hunter2");
    },
  },
  nothing: { description: "Answers nothing.", run: () => undefined },
};

export type Vectors = {
  site: string;
  secret: string;
  key: string;
  now: number;
  body_signatures: { name: string; secret: string; timestamp: number; body: string; signature: string }[];
  user_signatures: { name: string; secret: string; site: string; user: { id: string; email?: string; name?: string }; tool: string; at: number; canonical: string; signature: string; meta: Record<string, unknown> }[];
  identity_tokens: { name: string; secret: string; site: string; user: { id: string | number; email?: string; name?: string }; seconds: number; now: number; claims: Record<string, unknown>; token: string; identity: Record<string, unknown> }[];
  redaction: { name: string; input: unknown; output: unknown }[];
  door: { cases: { name: string; authorization: string; body: string; expect: { status: number; json?: unknown; body?: string } }[] };
};
