import OpenAI from 'openai';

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
  sdk_version: '7.68.0',
  plain: plainOK,
  stream: streamOK,
  tool_call: toolOK,
  cap_cutoff: capCutoff,
  provider_side_tool_refusal: providerRefusal,
}));
