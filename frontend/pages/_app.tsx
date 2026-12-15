import Head from "next/head";
import type { AppProps } from "next/app";
import { useRouter } from "next/router";
import { useEffect, useState } from "react";
import "/app/globals.scss";

export default function App({ Component, pageProps }: AppProps) {
  const router = useRouter();
  const [isNavigating, setIsNavigating] = useState(false);

  useEffect(() => {
    const start = () => setIsNavigating(true);
    const stop = () => setIsNavigating(false);

    router.events.on("routeChangeStart", start);
    router.events.on("routeChangeComplete", stop);
    router.events.on("routeChangeError", stop);
    return () => {
      router.events.off("routeChangeStart", start);
      router.events.off("routeChangeComplete", stop);
      router.events.off("routeChangeError", stop);
    };
  }, [router]);

  return <>
    <Head><link rel="icon" type="image/svg+xml" href="/pixels/sun.svg" /></Head>
    {isNavigating && <div className="page-loading" role="status" aria-live="polite">
      <div className="page-loading-track"><span /></div>
      <span className="sr-only">Loading page...</span>
    </div>}
    <Component {...pageProps} />
  </>;
}
