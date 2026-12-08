#!/usr/bin/env node
import { KeyveilMcpServer, parseMcpEnvConfig } from './server.js';

try {
  const config = parseMcpEnvConfig(process.env);
  const server = new KeyveilMcpServer(config);
  server.startStdio(process.stdin, process.stdout);
} catch (err) {
  process.stderr.write(
    `[keyveil-mcp] startup failed: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
}
