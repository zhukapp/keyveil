import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { normalizeIpString } from '@keyveil/core';

type LookupCallback =
  | ((err: NodeJS.ErrnoException | null, address: string, family: number) => void)
  | ((
      err: NodeJS.ErrnoException | null,
      addresses: Array<{ address: string; family: number }>,
    ) => void);

function toBufferBody(body: RequestInit['body']): Promise<Buffer | null> {
  if (body === undefined || body === null) {
    return Promise.resolve(null);
  }
  if (typeof body === 'string') {
    return Promise.resolve(Buffer.from(body, 'utf8'));
  }
  if (Buffer.isBuffer(body)) {
    return Promise.resolve(body);
  }
  if (body instanceof Uint8Array) {
    return Promise.resolve(Buffer.from(body.buffer, body.byteOffset, body.byteLength));
  }
  if (body instanceof ArrayBuffer) {
    return Promise.resolve(Buffer.from(body));
  }
  if (ArrayBuffer.isView(body)) {
    return Promise.resolve(Buffer.from(body.buffer, body.byteOffset, body.byteLength));
  }
  if (body instanceof URLSearchParams) {
    return Promise.resolve(Buffer.from(body.toString(), 'utf8'));
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    return body.arrayBuffer().then((buf) => Buffer.from(buf));
  }
  if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
    return (async () => {
      const reader = (body as ReadableStream<Uint8Array>).getReader();
      const chunks: Buffer[] = [];
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
      return Buffer.concat(chunks);
    })();
  }
  return Promise.resolve(Buffer.from(String(body), 'utf8'));
}

function buildResponseHeaders(rawHeaders: string[]): Headers {
  const headers = new Headers();
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    const value = rawHeaders[i + 1];
    if (name) {
      headers.append(name, value);
    }
  }
  return headers;
}

function isBodylessStatus(status: number, method: string): boolean {
  return (
    method.toUpperCase() === 'HEAD' ||
    status === 101 ||
    status === 204 ||
    status === 205 ||
    status === 304
  );
}

/**
 * Create a Fetch-compatible function backed by Node's built-in `node:http` / `node:https`
 * that pins the TCP connection to pre-validated `resolvedIps` via a custom `lookup` callback.
 *
 * Security guarantees:
 * - Eliminates post-DNS SSRF TOCTOU / DNS rebinding by NEVER re-resolving DNS.
 * - Preserves original `Host` header and TLS `servername` (SNI + cert verification).
 * - Never follows HTTP redirects automatically (returns 3xx responses raw).
 * - Uses `agent: false` so sockets from other IPs are never reused across requests.
 * - Streams response bodies via Web `ReadableStream<Uint8Array>` with backpressure & cancel cleanup.
 */
export function createPinnedFetch(resolvedIps: string[]): typeof fetch {
  const normalizedIps = resolvedIps
    .map((ip) => normalizeIpString(ip))
    .filter((ip) => net.isIP(ip) !== 0);

  if (normalizedIps.length === 0) {
    throw new Error('createPinnedFetch requires at least one valid resolved IP address');
  }

  const pinnedEntries = normalizedIps.map((address) => ({
    address,
    family: net.isIP(address) === 6 ? 6 : 4,
  }));

  const pinnedLookup = (
    _hostname: string,
    optsOrCb: unknown,
    maybeCb?: LookupCallback,
  ): void => {
    const callback = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as
      | LookupCallback
      | undefined;
    const opts =
      typeof optsOrCb === 'object' && optsOrCb !== null
        ? (optsOrCb as { all?: boolean; family?: number })
        : {};

    if (!callback) return;

    const filtered =
      opts.family === 4 || opts.family === 6
        ? pinnedEntries.filter((e) => e.family === opts.family)
        : pinnedEntries;
    const chosen = filtered.length > 0 ? filtered : pinnedEntries;

    if (opts.all) {
      (
        callback as (
          err: NodeJS.ErrnoException | null,
          addresses: Array<{ address: string; family: number }>,
        ) => void
      )(null, chosen);
    } else {
      (callback as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
        null,
        chosen[0].address,
        chosen[0].family,
      );
    }
  };

  const pinnedFetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const rawUrl =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const url = new URL(rawUrl);

    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(`Unsupported protocol "${url.protocol}" in pinned fetch`);
    }

    const method = (
      init?.method ??
      (typeof Request !== 'undefined' && input instanceof Request ? input.method : 'GET')
    ).toUpperCase();

    const signal =
      init?.signal ??
      (typeof Request !== 'undefined' && input instanceof Request ? input.signal : undefined);

    if (signal?.aborted) {
      throw signal.reason instanceof Error
        ? signal.reason
        : new DOMException('The operation was aborted', 'AbortError');
    }

    const reqHeaders = new Headers(
      typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined,
    );
    if (init?.headers) {
      const override = new Headers(init.headers);
      override.forEach((value, key) => {
        reqHeaders.set(key, value);
      });
    }

    const bodyBuffer =
      method === 'GET' || method === 'HEAD' ? null : await toBufferBody(init?.body);

    const outgoingHeaders: Record<string, string | string[]> = {};
    reqHeaders.forEach((value, key) => {
      outgoingHeaders[key.toLowerCase()] = value;
    });
    // Always pin Host header to the validated target URL's host
    outgoingHeaders.host = url.host;
    if (bodyBuffer !== null && !outgoingHeaders['content-length']) {
      outgoingHeaders['content-length'] = String(bodyBuffer.byteLength);
    }

    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number.parseInt(url.port, 10) : isHttps ? 443 : 80;
    const rawHost = normalizeIpString(url.hostname);
    const isIpLiteral = net.isIP(rawHost) !== 0;

    return new Promise<Response>((resolve, reject) => {
      let settled = false;

      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        cleanupAbort();
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const requestOptions: https.RequestOptions = {
        protocol: url.protocol,
        hostname: rawHost,
        port,
        path: `${url.pathname}${url.search}`,
        method,
        headers: outgoingHeaders,
        agent: false,
        lookup: pinnedLookup as http.RequestOptions['lookup'],
        ...(isHttps && !isIpLiteral ? { servername: rawHost } : {}),
      };

      const req = isHttps
        ? https.request(requestOptions)
        : http.request(requestOptions);

      const onAbort = () => {
        const reason =
          signal?.reason instanceof Error
            ? signal.reason
            : new DOMException('The operation was aborted', 'AbortError');
        req.destroy(reason);
        fail(reason);
      };

      const cleanupAbort = () => {
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }

      req.on('error', (err) => {
        fail(err);
      });

      req.on('response', (res) => {
        if (settled) {
          res.destroy();
          return;
        }
        settled = true;
        cleanupAbort();

        const status = res.statusCode ?? 502;
        const statusText = res.statusMessage ?? '';
        const responseHeaders = buildResponseHeaders(res.rawHeaders);

        if (isBodylessStatus(status, method)) {
          res.resume();
          resolve(
            new Response(null, {
              status,
              statusText,
              headers: responseHeaders,
            }),
          );
          return;
        }

        const responseStream = new ReadableStream<Uint8Array>({
          start(controller) {
            let closed = false;

            const safeClose = () => {
              if (closed) return;
              closed = true;
              try {
                controller.close();
              } catch {
                // Stream already closed/cancelled
              }
            };

            const safeError = (err: unknown) => {
              if (closed) return;
              closed = true;
              try {
                controller.error(err);
              } catch {
                // Stream already errored/cancelled
              }
            };

            res.on('data', (chunk: Buffer | string) => {
              if (closed) return;
              const bytes = Buffer.isBuffer(chunk)
                ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
                : new TextEncoder().encode(chunk);
              try {
                controller.enqueue(bytes);
                if (controller.desiredSize !== null && controller.desiredSize <= 0) {
                  res.pause();
                }
              } catch {
                closed = true;
                res.destroy();
              }
            });

            res.on('end', () => {
              safeClose();
            });

            res.on('error', (err) => {
              safeError(err);
            });

            res.on('aborted', () => {
              safeError(new Error('Upstream response stream aborted'));
            });
          },
          pull() {
            res.resume();
          },
          cancel() {
            res.destroy();
          },
        });

        resolve(
          new Response(responseStream, {
            status,
            statusText,
            headers: responseHeaders,
          }),
        );
      });

      if (bodyBuffer !== null && bodyBuffer.byteLength > 0) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  };

  return pinnedFetch as typeof fetch;
}
