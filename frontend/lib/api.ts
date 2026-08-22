const DEFAULT_API_URL = "http://localhost:5000";

export function getApiUrl() {
  if (typeof window === "undefined") {
    return process.env.API_URL || process.env.NEXT_PUBLIC_API_URL || DEFAULT_API_URL;
  }
  return process.env.NEXT_PUBLIC_API_URL || "/api";
}
