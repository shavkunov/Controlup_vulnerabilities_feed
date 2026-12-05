import { type Server, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

// Answers like the OpenAI Responses API with one structured output and records the request.
export const startOpenAiStub = async (answer: object) => {
  const requests: Record<string, unknown>[] = [];
  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      requests.push(JSON.parse(body));
      const content = [{ type: 'output_text', text: JSON.stringify(answer), annotations: [] }];
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          id: 'resp_test',
          object: 'response',
          status: 'completed',
          output: [{ id: 'msg_test', type: 'message', role: 'assistant', content }],
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { baseURL: `http://127.0.0.1:${port}`, requests, close: () => server.close() };
};

// The step's JSON input: the text of the user message that LangChain sends.
export const userInput = (request: Record<string, unknown> | undefined): string => {
  const messages = (request?.input ?? []) as { role?: string; content?: unknown }[];
  const content = messages.find((message) => message.role === 'user')?.content;
  return typeof content === 'string'
    ? content
    : ((content ?? []) as { text?: string }[]).map((part) => part.text ?? '').join('');
};
