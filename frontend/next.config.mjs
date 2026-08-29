
/** @type {import('next').NextConfig} */
const backendUrl = process.env.API_URL || "http://127.0.0.1:5000";

const nextConfig = {
  output: "standalone",
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${backendUrl}/:path*` }];
  },
};

export default nextConfig;
