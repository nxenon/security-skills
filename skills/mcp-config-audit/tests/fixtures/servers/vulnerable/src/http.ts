// Deliberately vulnerable HTTP transport, for tests only.
import express from "express";
import cors from "cors";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(cors());
const transport = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: false });

app.post("/mcp", (req, res) => {
  const token = req.query.token;
  console.log("auth header", req.headers.authorization);
  const handle = Math.random().toString(36);
  fetch(target, { method: "POST" });
});
app.listen(8080, "0.0.0.0");
