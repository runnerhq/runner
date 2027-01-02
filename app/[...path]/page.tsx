import { notFound, redirect } from "next/navigation";
import { createCms } from "v0-cms";
import { Content } from "v0-cms/react";
import config from "@/v0-cms.config";
import { title } from "@/lib/access";
import { connected } from "@/lib/api";
import { Site } from "@/components/site";
import { Auth } from "@/components/auth";
import { Pricing } from "@/components/pricing";
import { Problem } from "@/components/problem";
import { ConsoleLayout } from "@/components/console";
const cms = createCms({ config });
type Props = {
  params: Promise<{ path: string[] }>;
  searchParams: Promise<{ reason?: string }>;
};
export async function generateMetadata({ params }: Props) {
  const path = (await params).path.join("/");
  return {
    title:
      title(path) ??
      (path === "faq"
        ? "FAQ"
        : path === "404"
          ? "404"
          : path.charAt(0).toUpperCase() + path.slice(1).replaceAll("-", " ")),
    robots: title(path) ? { index: false } : undefined,
  };
}
export default async function Route({ params, searchParams }: Props) {
  const parts = (await params).path;
  const path = parts.join("/");
  if (parts.some((p) => p.includes("/") || p.includes("\\"))) notFound();
  if (title(path)) {
    if (!connected) redirect("/login");
    return <ConsoleLayout path={path} />;
  }
  if (["login", "register", "forgot-password"].includes(path))
    return <Auth path={path} />;
  if (["500", "unauthorized"].includes(path))
    return <Problem code={path} reason={(await searchParams).reason} />;
  if (path === "pricing")
    return (
      <Site>
        <div className="wrap section">
          <h1>Software licenses for your own hardware.</h1>
          <Pricing />
        </div>
      </Site>
    );
  if (
    ![
      "docs",
      "about",
      "product",
      "use-cases",
      "support",
      "security",
      "faq",
      "privacy",
      "terms",
      "schedule",
    ].includes(path)
  )
    notFound();
  const entry = await cms.getEntry("pages", path);
  if (!entry || entry.data.status !== "published") notFound();
  return (
    <Site>
      <article className="reading">
        <h1>{entry.data.title}</h1>
        <Content className="prose" markdown={entry.body} />
      </article>
    </Site>
  );
}
