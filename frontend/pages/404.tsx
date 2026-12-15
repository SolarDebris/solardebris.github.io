import Link from "next/link";
import Layout from "../components/layout";
import Pixel from "../components/pixel";

export default function NotFound() {
  return (
    <Layout>
      <div className="flex flex-col items-center gap-6 px-4 py-20 text-center">
        <Pixel name="astronaut" size={168} />
        <h1 className="font-grotesk text-4xl text-dr-purple">404 · Lost in orbit</h1>
        <Link href="/" className="text-dr-cyan underline underline-offset-4">← Back home</Link>
      </div>
    </Layout>
  );
}
