import Image from "next/image";
import Link from "next/link";
import logo from "../public/images/logo.png";

export default function Navbar() {
  return (
    <header className="bg-dr-current_line text-dr-cyan font-grotesk">
      <div className="mx-auto flex max-w-4xl min-h-16 justify-between items-center px-4">
        <a href="https://github.com/SolarDebris" aria-label="SolarDebris on GitHub"
           className="flex items-center gap-2 hover:text-dr-foreground">
          <Image src={logo} alt="" width={36} height={36} className="rounded-full" />
          <span className="hidden min-[380px]:inline">SolarDebris</span>
        </a>
        <nav className="flex gap-3 sm:gap-6 text-sm uppercase">
          <Link className="py-3 hover:underline" href="/">Home $</Link>
          <Link className="py-3 hover:underline" href="/posts">./ Posts</Link>
          <Link className="py-3 hover:underline" href="/contact">./ Contact</Link>
        </nav>
      </div>
    </header>
  );
}
