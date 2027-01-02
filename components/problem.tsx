import { Site } from "./site";
export function Problem({ code, reason }: { code: string; reason?: string }) {
  const plan = reason === "Team" || reason === "Enterprise";
  return (
    <Site>
      <div className="reading">
        <h1>
          {code === "404"
            ? "Page not found"
            : code === "500"
              ? "Something went wrong"
              : "Access restricted"}
        </h1>
        <p>
          {code === "404"
            ? "Check the address or choose a link below."
            : code === "500"
              ? "We couldn’t load this page. Please try again."
              : plan
                ? `This feature requires a verified ${reason} license.`
                : reason === "Admin" || reason === "Operator"
                  ? `You need the ${reason} role to open this page.`
                  : "Check your permissions and license with your workspace administrator."}
        </p>
        <div className="row">
          {plan && <a href="/billing/upgrade">Review plans</a>}
          <a href="/dashboard">Dashboard</a>
          <a href="/login">Sign in</a>
          <a href="/docs">Docs</a>
          <a href="/">Home</a>
        </div>
      </div>
    </Site>
  );
}
