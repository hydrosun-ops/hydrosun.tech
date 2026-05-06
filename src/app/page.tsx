import {
  Show,
  SignInButton,
  SignUpButton,
  UserButton,
} from "@clerk/nextjs";
import Link from "next/link";

export default function Home() {
  return (
    <main className="flex flex-1 flex-col">
      <header className="flex items-center justify-between px-6 py-4 border-b border-border">
        <Link href="/" className="font-semibold tracking-tight">
          hydrosun
        </Link>
        <div className="flex items-center gap-3">
          <Show
            when="signed-in"
            fallback={
              <>
                <SignInButton mode="modal">
                  <button className="text-sm font-medium hover:underline">
                    Sign in
                  </button>
                </SignInButton>
                <SignUpButton mode="modal">
                  <button className="text-sm font-medium rounded-md bg-primary text-primary-foreground px-3 py-1.5 hover:opacity-90">
                    Sign up
                  </button>
                </SignUpButton>
              </>
            }
          >
            <Link
              href="/dashboard"
              className="text-sm font-medium hover:underline"
            >
              Dashboard
            </Link>
            <UserButton />
          </Show>
        </div>
      </header>

      <section className="flex flex-1 items-center justify-center px-6">
        <div className="max-w-2xl text-center space-y-6">
          <h1 className="text-4xl sm:text-5xl font-semibold tracking-tight">
            Build it here.
          </h1>
          <p className="text-lg text-muted-foreground">
            Next.js + Tailwind + shadcn/ui + Drizzle on Neon + Clerk auth.
            Deployed on Vercel. Edit{" "}
            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-sm">
              src/app/page.tsx
            </code>{" "}
            to start.
          </p>
        </div>
      </section>
    </main>
  );
}
