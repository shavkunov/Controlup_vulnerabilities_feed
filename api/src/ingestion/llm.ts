import { ChatOpenAI } from '@langchain/openai';
import type { z } from 'zod';

export type ReasoningEffort = 'none' | 'low' | 'medium' | 'high';

type ChatOptions = {
  apiKey: string;
  model: string;
  baseURL?: string;
  effort: ReasoningEffort;
  maxTokens: number;
};

// One LangChain chat model per step: Responses API, nothing stored at OpenAI (store: false).
export const createChat = ({
  apiKey,
  model,
  baseURL,
  effort,
  maxTokens,
}: ChatOptions): ChatOpenAI =>
  new ChatOpenAI({
    apiKey,
    model,
    configuration: { baseURL },
    useResponsesApi: true,
    zdrEnabled: true,
    reasoning: { effort },
    maxTokens,
    timeout: 60_000,
    maxRetries: 2,
  });

// The step's instructions and its JSON input in, an object that fits the zod schema out.
export const askStructured = async <T extends Record<string, unknown>>(
  chat: ChatOpenAI,
  schema: z.ZodType<T>,
  name: string,
  instructions: string,
  input: unknown,
): Promise<T> =>
  chat.withStructuredOutput<T>(schema, { name, method: 'jsonSchema', strict: true }).invoke([
    ['system', instructions],
    ['human', JSON.stringify(input)],
  ]);
