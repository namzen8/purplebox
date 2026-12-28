/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  compress: false, // the gate matches flags in response bodies; do not gzip them away
};
export default nextConfig;
