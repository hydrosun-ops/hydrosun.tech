@AGENTS.md

# hydrosun.tech

Next.js app for hydrosun. This file is loaded automatically by Claude Code — keep it short and current.

## Stack

- **Next.js 16** (App Router, Turbopack), **React 19**, **TypeScript**
- **Tailwind v4** + **shadcn/ui** (style: `new-york`, base color: `neutral`)
- **Drizzle ORM** on **Neon** (serverless Postgres, HTTP driver)
- **Clerk** for auth (`clerkMiddleware` in `src/proxy.ts`; Next 16 renamed middleware → proxy)
- Deploy: **Vercel** (push to `main` → production)

## Layout

```
src/
  app/              # routes (App Router)
    layout.tsx      # wraps with <ClerkProvider>
    page.tsx        # marketing home
    dashboard/      # protected by middleware
  db/
    schema.ts       # Drizzle tables — single source of truth
    index.ts        # `db` client (Neon HTTP)
  lib/
    utils.ts        # `cn()` helper
  proxy.ts          # Clerk auth (Next.js 16 renamed `middleware` → `proxy`); protects /dashboard and /api/protected
components.json     # shadcn config
drizzle.config.ts   # drizzle-kit config
drizzle/            # generated SQL migrations (commit these)
```

Path alias: `@/*` → `src/*`.

## Commands

```
pnpm dev          # local dev (Turbopack)
pnpm build        # production build
pnpm lint         # eslint
pnpm typecheck    # tsc --noEmit
pnpm db:generate  # generate SQL from schema.ts
pnpm db:migrate   # apply migrations to DATABASE_URL
pnpm db:push      # push schema directly (dev only, skips migrations)
pnpm db:studio    # browser GUI for the DB
```

Add a shadcn component: `pnpm dlx shadcn@latest add button` (drops into `src/components/ui/`).

## Conventions

- **Server Components by default**; add `"use client"` only when you need state, effects, or browser APIs.
- **Drizzle schema is source of truth.** Edit `src/db/schema.ts`, then `pnpm db:generate` and commit the new SQL in `drizzle/`. Never hand-write migrations.
- **Auth.** Server: `import { auth, currentUser } from "@clerk/nextjs/server"`. Client: `useUser`, `useAuth`. Protect routes by adding to `isProtectedRoute` matcher in `src/proxy.ts`. For client-side conditional UI use Clerk's `<Show when="signed-in">` (replaces v6's `<SignedIn>`/`<SignedOut>`).
- **Env.** Required vars live in `.env.example`. New env vars go there too. Production envs are set in Vercel.
- **Styling.** Use Tailwind utilities + shadcn primitives. Theme tokens are CSS vars in `src/app/globals.css` (`--primary`, `--muted`, etc.) — reference via `bg-primary text-primary-foreground`, never raw hex.

## Before opening a PR

```
pnpm lint && pnpm typecheck && pnpm build
```

CI runs the same three.
