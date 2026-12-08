import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

// 产物直接进 internal/web/dist 由 go:embed 读取（见 Makefile 的 web 目标）。
// 开发模式下把 /api 代理到本机 serve，前后端同源假设（Cookie + CSRF）保持不变。
export default defineConfig({
  plugins: [preact()],
  // 相对基址：应用可能被 fnOS 网关挂在 /app/<name>/ 下，绝对路径 /assets/... 会 404。
  base: "./",
  build: { outDir: "dist", emptyOutDir: true, target: "es2020" },
  server: { proxy: { "/api": "http://127.0.0.1:8099" } },
});
