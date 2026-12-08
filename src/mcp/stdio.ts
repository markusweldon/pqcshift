/**
 * `pqcshift mcp`: the MCP server on stdio. stdout carries only JSON-RPC; everything else goes to
 * stderr. Resolves when the client closes the connection.
 */
import { realpathSync } from 'node:fs';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { VERSION } from '../core/version';
import { createServer } from './server';

export function serveMcpStdio(root: string): Promise<void> {
  const real = realpathSync(root);
  process.stderr.write(`pqcshift ${VERSION} MCP server on Node ${process.version}; workspace ${real}\n`);
  return new Promise((done) => {
    serveStdio(() => createServer(real), { onerror: (e) => process.stderr.write(`pqcshift mcp: ${e.message}\n`) });
    process.stdin.on('end', () => done());
    process.stdin.on('close', () => done());
  });
}
