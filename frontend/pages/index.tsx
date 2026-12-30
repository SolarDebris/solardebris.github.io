import Link from "next/link";
import Layout from "../components/layout";
import Pixel from "../components/pixel";

export default function Home() {
  const linkStyle = "flex items-center gap-4 rounded-lg border border-dr-comment/60 bg-dr-current_line/40 px-5 py-4 text-xl font-grotesk hover:border-dr-cyan focus-visible:border-dr-cyan";

  return (
    <Layout>
      <div className="mx-auto max-w-4xl px-6 py-10 sm:py-20">
        <div className="flex flex-col-reverse items-center gap-6 sm:flex-row sm:justify-between">
          <div>
            <p className="text-dr-cyan font-mono">$ whoami</p>
            <h1 className="font-grotesk font-bold text-4xl md:text-6xl mt-3">
              Alex <span className="text-dr-comment">/</span> <span className="text-dr-purple">SolarDebris</span>
            </h1>
            <p className="mt-4 text-xl sm:text-2xl font-grotesk">Security researcher &amp; CTF player</p>
            <p className="mt-4 max-w-lg leading-relaxed">
              I'm a security researcher that has interest in browsers, linux kernel and embedded devices.
              I also enjoy pwn and reverse engineering challenges, emulation, and working with Binary Ninja.
            </p>
          </div>
          <div className="flex scale-75 -my-6 sm:my-0 sm:scale-100">
            <Pixel name="surfer" size={192} />
          </div>
        </div>
        <div className="mt-10 grid gap-4 sm:grid-cols-2">
          <Link className={linkStyle} href="/posts">
            <Pixel name="disk" size={48} />
            CTF writeups <span aria-hidden="true" className="ml-auto text-dr-cyan">→</span>
          </Link>
          <a className={linkStyle} href="https://github.com/SolarDebris?tab=repositories">
            <Pixel name="terminal" size={48} />
            GitHub projects <span aria-hidden="true" className="ml-auto text-dr-cyan">↗</span>
          </a>
        </div>
        <p className="mt-10 border-t border-dr-current_line pt-6 leading-relaxed">
          Away from the keyboard, I like surfing, snowboarding, and chess.
        </p>
      </div>
    </Layout>
  );
}
