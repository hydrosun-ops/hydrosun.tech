import { auth, currentUser } from "@clerk/nextjs/server";

export default async function DashboardPage() {
  const { userId } = await auth();
  const user = await currentUser();

  return (
    <main className="flex flex-1 flex-col px-6 py-12 max-w-3xl mx-auto w-full">
      <h1 className="text-3xl font-semibold tracking-tight">Dashboard</h1>
      <p className="mt-2 text-muted-foreground">
        Signed in as{" "}
        <span className="font-mono text-foreground">
          {user?.primaryEmailAddress?.emailAddress ?? userId}
        </span>
      </p>
    </main>
  );
}
