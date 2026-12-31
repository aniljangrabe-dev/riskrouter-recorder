# Examples

Every one runs as it is: no account, no model key, and nothing sent. Run them from the repository's top folder. Each
writes a journal to a new temporary folder, or to the folder you name.

| Example | Needs | Shows |
| --- | --- | --- |
| [`quickstart.mjs`](quickstart.mjs) | Node 20 | Recording, checking, and what each kind of tampering looks like |
| [`quickstart.py`](quickstart.py) | Python 3.8 | The same, in Python |
| [`langchain_agent.py`](langchain_agent.py) | `pip install langchain-core` | One agent run becomes one record, with its tool and model calls |
| [`langchain_middleware.py`](langchain_middleware.py) | `pip install langchain` | An agent made with `create_agent`, through [middleware](../docs/langchain.md) |
| [`openai_agents.py`](openai_agents.py) | `pip install openai-agents` | The same with the OpenAI Agents SDK, with its own trace export to OpenAI turned off |
| [`opentelemetry.mjs`](opentelemetry.mjs) | `npm install @opentelemetry/sdk-trace-base` | Marked spans become records; the others are left alone |
| [`mcp-client.mjs`](mcp-client.mjs) | Node 20 | What Claude, an IDE or another MCP client does with the local server |

The framework examples use a scripted model so that they run anywhere; the comment in each says where yours goes.
They keep SHA-256 digests of prompts and answers, not the text. To keep the text in your own journal, pass
`include_content=True` (Python) or `includeContent: true` (Node).

RiskRouter's tests run every example against the current release of each framework whenever this code changes.
