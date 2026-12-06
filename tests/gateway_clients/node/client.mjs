import OpenAI from 'openai';
import { zodFunction } from 'openai/helpers/zod';
import { VERSION } from 'openai/version';
import { z } from 'zod/v4';

const [baseURL, apiKey, model] = process.argv.slice(2);
const client = new OpenAI({ apiKey, baseURL, maxRetries: 0, timeout: 10_000 });
const messages = (content) => [{ role: 'user', content }];

const plain = await client.chat.completions.create({ model, messages: messages('plain') });
const plainOK = plain.choices[0].message.content === 'plain ok';

const stream = await client.chat.completions.create({
  model,
  messages: messages('stream'),
  stream: true,
});
let streamed = '';
for await (const chunk of stream) {
  streamed += chunk.choices[0]?.delta?.content ?? '';
}
const streamOK = streamed === 'stream ok';

const tools = [
  {
    type: 'function',
    function: {
      name: 'run',
      description: 'Return the named local status value.',
      parameters: {
        type: 'object',
        properties: { command: { type: 'string' } },
        required: ['command'],
      },
    },
  },
];
const tool = await client.chat.completions.create({ model, messages: messages('tool'), tools });
const toolCall = tool.choices[0].message.tool_calls?.[0];
const toolOK = toolCall?.type === 'function'
  && toolCall.function.name === 'run'
  && JSON.stringify(JSON.parse(toolCall.function.arguments)) === JSON.stringify({ command: 'status' });

// A tool written from a zod schema by the client's own function, run as the client's example for zod tools runs it.
const ListParams = z.object({ genre: z.enum(['mystery', 'nonfiction', 'memoir', 'romance', 'historical']) });
let listed = null;
const runner = client.chat.completions.runTools({
  model,
  stream: true,
  tools: [
    zodFunction({
      name: 'listBooks',
      function: async ({ genre }) => {
        listed = genre;
        return [{ name: 'To Kill a Mockingbird', id: 'a1' }];
      },
      parameters: ListParams,
      description: 'List queries books by genre, and returns a list of names of books',
    }),
  ],
  messages: messages('typed tool'),
});
const typedOK = (await runner.finalContent()) === 'typed tool ok' && listed === 'mystery';

// The second turn of a tool call: the reply's message goes back as it came, as the client's example
// function-call.ts pushes it, then the tool's result.
const conversation = messages('second turn');
const first = await client.chat.completions.create({ model, messages: conversation, tools });
const message = first.choices[0].message;
conversation.push(message);
for (const call of message.tool_calls ?? []) {
  conversation.push({ role: 'tool', tool_call_id: call.id, content: 'status ok' });
}
const second = await client.chat.completions.create({ model, messages: conversation, tools });
const secondTurnOK = conversation.length === 3 && second.choices[0].message.content === 'second turn ok';

let providerRefusal = false;
try {
  await client.chat.completions.create({
    model,
    messages: messages('provider-side'),
    web_search_options: { search_context_size: 'low' },
  });
} catch (error) {
  providerRefusal = error?.status === 403;
}

let capCutoff = false;
for (let attempt = 0; attempt < 10; attempt += 1) {
  try {
    await client.chat.completions.create({ model, messages: messages('cap') });
  } catch (error) {
    capCutoff = error?.status === 403;
    break;
  }
}

console.log(JSON.stringify({
  client: 'Node',
  sdk_version: VERSION,
  plain: plainOK,
  stream: streamOK,
  tool_call: toolOK,
  typed_tool: typedOK,
  second_turn: secondTurnOK,
  cap_cutoff: capCutoff,
  provider_side_tool_refusal: providerRefusal,
}));
