// zai_bridge_call.mjs — one-shot chat completion via z-ai-web-dev-sdk.
// Usage: node zai_bridge_call.mjs --prompt <text> --output <path.json>
// Writes {"content": "<assistant text>"} to --output. Exit 1 on failure.

import ZAI from 'z-ai-web-dev-sdk';
import { writeFileSync } from 'node:fs';

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--prompt' || a === '--system' || a === '--output') {
      args[a.replace(/^--/, '')] = argv[++i];
    } else {
      args._.push(a);
    }
  }
  return args;
}

const argv = parseArgs(process.argv);
const prompt = argv.prompt;
const output = argv.output;
const system = argv.system;

if (!prompt || !output) {
  console.error('zai_bridge_call.mjs: --prompt and --output are required');
  process.exit(2);
}

try {
  const zai = await ZAI.create();
  const messages = [];
  if (system) messages.push({ role: 'assistant', content: system });
  messages.push({ role: 'user', content: prompt });
  const completion = await zai.chat.completions.create({
    messages,
    thinking: { type: 'disabled' },
  });
  const content = completion.choices?.[0]?.message?.content;
  if (typeof content !== 'string' || content.trim().length === 0) {
    console.error('zai_bridge_call.mjs: empty completion content');
    process.exit(3);
  }
  writeFileSync(output, JSON.stringify({ content }));
  process.exit(0);
} catch (err) {
  console.error(`zai_bridge_call.mjs: ${err?.message || err}`);
  process.exit(1);
}
