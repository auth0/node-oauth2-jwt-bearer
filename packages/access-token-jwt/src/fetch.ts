import { URL } from 'url';
import { Agent as HttpAgent, get as getHttp } from 'http';
import { Agent as HttpsAgent, get as getHttps } from 'https';
import { once } from 'events';
import type { ClientRequest, IncomingMessage } from 'http';
import { TextDecoder } from 'util';

const decoder = new TextDecoder();

const concat = (...buffers: Uint8Array[]): Uint8Array => {
  const size = buffers.reduce((acc, { length }) => acc + length, 0);
  const buf = new Uint8Array(size);
  let i = 0;
  buffers.forEach((buffer) => {
    buf.set(buffer, i);
    i += buffer.length;
  });
  return buf;
};

const protocols: {
  [protocol: string]: (...args: Parameters<typeof getHttps>) => ClientRequest;
} = {
  'https:': getHttps,
  'http:': getHttp,
};

export interface FetchOptions {
  agent?: HttpAgent | HttpsAgent;
  timeoutDuration?: number;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface RawResponse {
  statusCode: number | undefined;
  body: Uint8Array;
}

// Performs the request and returns the status and the unparsed body, leaving
// the interpretation of both to the caller.
export const request = async (
  url: URL,
  { agent, timeoutDuration: timeout, headers, signal }: FetchOptions
): Promise<RawResponse> => {
  const req = protocols[url.protocol](url.href, {
    agent,
    timeout,
    headers,
    signal,
  });

  const [response] = <[IncomingMessage]>await once(req, 'response');

  const parts = [];
  for await (const part of response) {
    parts.push(part);
  }

  return { statusCode: response.statusCode, body: concat(...parts) };
};

const fetch = async <TResponse>(
  url: URL,
  options: FetchOptions
): Promise<TResponse> => {
  const { statusCode, body } = await request(url, options);

  if (statusCode !== 200) {
    throw new Error(
      `Failed to fetch ${url.href}, responded with ${statusCode}`
    );
  }

  try {
    return JSON.parse(decoder.decode(body));
  } catch (err) {
    throw new Error(`Failed to parse the response from ${url.href}`);
  }
};

export default fetch;
