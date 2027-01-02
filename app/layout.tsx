import "@fontsource-variable/inter";
import "./globals.css";
import { cookies } from "next/headers";
export const metadata = {
  title: {
    default: "Runner — Build and test on your own hardware",
    template: "%s | Runner",
  },
  description:
    "Run unlimited software builds and tests on computers you already own. Start free with up to five devices.",
};
export const viewport = {
  themeColor: "#f5c842",
  width: "device-width",
  initialScale: 1,
};
export default async function Root({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html
      lang="en-US"
      className="bg-background"
      data-theme={
        (await cookies()).get("appearance")?.value === "dark" ? "dark" : "light"
      }
    >
      <body className="font-sans">{children}</body>
    </html>
  );
}
