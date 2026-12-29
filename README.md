# OpenScanner

A layered Python CLI (`openscanner`) that builds a code **knowledge graph** with a deterministic **Context Engine** and a provider-agnostic **LLM Explainer**.

## Architecture

1. **Presentation / CLI (`src/codegraph_cli/cli/`)** — Typer commands (`build`, `ask`, `path`, `clean`, `chronicle`) and Rich terminal UI. Zero business logic, subprocess calls, JSON parsing, or direct file reads.
2. **Orchestration / Core (`src/codegraph_cli/core/`)** — Pydantic settings (`config.py`), domain exceptions (`exceptions.py`), and workflow coordinator (`orchestrator.py`).
3. **Graph Adapter (`src/codegraph_cli/integrations/graph/`)** — Safe subprocess runner (`runner.py`), artifact parser (`parser.py`), and Pydantic schemas (`models.py`).
4. **Context Engine (`src/codegraph_cli/context/`)** — Prompt payload builder (`builder.py`), deterministic token pruner (`pruner.py`), and grounded prompt templates (`prompts.py`).
5. **LLM Provider (`src/codegraph_cli/llm/`)** — Abstract `LLMClient` interface (`base.py`), OpenAI-compatible client (`openai_client.py` for OpenAI, Gemini, OpenRouter, Ollama), native Anthropic Messages client (`anthropic_client.py` for Claude), provider factory (`factory.py`), and `ExplainerService` (`explainer.py`).

## Install

Requires Python 3.11+.

**Global (anywhere on your PC — recommended):**

```bash
# Using uv
uv tool install openscanner

# Or using pipx
pipx install openscanner
```

**Inside a project / virtual environment:**

```bash
# Using pip
pip install openscanner

# Or using uv
uv add openscanner
```

**Upgrade to the latest version:**

```bash
uv tool upgrade openscanner
# or: pip install --upgrade openscanner
```

### Local Development

```bash
git clone https://github.com/anikdey72196-ops/openscanner.git
cd openscanner
uv venv --python 3.11
uv pip install -e ".[dev]"
cp .env.example .env
```

> **Zero repo clutter:** Graph output is redirected to the OS cache directory (`%LOCALAPPDATA%\codegraph\graphs\` on Windows, `~/Library/Caches/codegraph/graphs/` on macOS, `~/.cache/codegraph/graphs/` on Linux). Each repository is stored under `<repo-name>-<12-char-sha256>/` hashed from its resolved path (case-normalized on Windows), so two repos sharing a folder name (e.g., two `backend/` repos) never collide. Override the root with `CODEGRAPH_CACHE_DIR`.

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `LLM_PROVIDER` | `auto` | Provider backend: `auto`, `openai`, `anthropic` (`claude`), `gemini` (`google`), `openrouter`, `ollama`, or `custom`. |
| `OPENAI_API_KEY` | *(optional)* | Dedicated OpenAI API key. |
| `ANTHROPIC_API_KEY` | *(optional)* | Dedicated Anthropic (Claude) API key. |
| `GEMINI_API_KEY` | *(optional)* | Dedicated Google Gemini API key (`GOOGLE_API_KEY` is also accepted). |
| `LLM_API_KEY` | *(optional)* | Generic fallback API key for any remote provider. Optional for local endpoints (`localhost`, `127.0.0.1`, `::1`) and `--raw` commands. |
| `LLM_BASE_URL` | *(per provider)* | Optional endpoint override (`https://api.openai.com/v1`, `https://api.anthropic.com/v1`, `https://generativelanguage.googleapis.com/v1beta/openai/`, etc.). |
| `LLM_MODEL` | *(per provider)* | Optional model override (`gpt-4o-mini`, `claude-sonnet-5-6`, `gemini-4-hydrogen`, etc.). |
| `LLM_TEMPERATURE` | `0.2` | Sampling temperature (`0.0`–`2.0`). |
| `LLM_MAX_TOKENS` | `1024` | Maximum tokens generated in the LLM response. |
| `MAX_CONTEXT_TOKENS` | `4000` | Token budget for the pruned graph context sent to the LLM. |
| `GRAPH_TIMEOUT` | `120` | Subprocess timeout (seconds) for graph commands. |
| `GRAPH_BIN` | *(auto)* | Optional path or binary name override for the graph CLI. |
| `CODEGRAPH_CACHE_DIR` | *(OS cache dir)* | Override the root directory where out-of-repo graphs are stored. |

#### Switching Providers

**OpenAI**
```env
LLM_PROVIDER=openai
OPENAI_API_KEY=sk-...
LLM_MODEL=gpt-4o-mini
```

**Anthropic (Claude)**
```env
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
LLM_MODEL=claude-sonnet-5-6
```

**Google (Gemini)**
```env
LLM_PROVIDER=gemini
GEMINI_API_KEY=AIza...
LLM_MODEL=gemini-4-hydrogen
```

**OpenRouter**
```env
LLM_PROVIDER=openrouter
LLM_API_KEY=sk-or-...
LLM_BASE_URL=https://openrouter.ai/api/v1
LLM_MODEL=anthropic/claude-sonnet-5-6
```

**Ollama (local)**
```env
LLM_PROVIDER=ollama
LLM_BASE_URL=http://localhost:11434/v1
LLM_MODEL=llama3.1
```

> With `LLM_PROVIDER=auto` (default), you can simply set `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, or `OPENAI_API_KEY`—or pass a `sk-ant-...` / `AIza...` key via `LLM_API_KEY`—and OpenScanner will select the matching endpoint and default model automatically.

## Usage

```bash
# Build a full knowledge graph (or incremental update)
openscanner build .
openscanner build . --update --no-viz

# Ask a question (LLM explanation or offline --raw output)
openscanner ask "How does config loading work?" --repo .
openscanner ask "How does config loading work?" --raw

# Trace shortest dependency path between two symbols
openscanner path ask_command CodeGraphOrchestrator --repo .
openscanner path ask_command CodeGraphOrchestrator --raw

# Inspect or clean cached graphs in the OS cache directory
openscanner clean --path
openscanner clean --repo .
openscanner clean --all

# Show full tracebacks on error
openscanner ask "Explain orchestration" --debug
```

## Sample Output

`openscanner ask "How does config loading work?" --raw` (offline subgraph output):

```text
╭───────────────────────────── Graph Query Output ─────────────────────────────╮
│ Graph: .../openscanner-a1b2c3d4e5f6/graph.json (290 nodes) | BFS depth=2     │
│ Start: ['config.py', 'ConfigError', ...] | 86 nodes found                    │
│                                                                              │
│ NODE config.py [src=src/codegraph_cli/core/config.py loc=L1]                 │
│ NODE Settings [src=src/codegraph_cli/core/config.py loc=L43]                 │
│ NODE load_settings() [src=src/codegraph_cli/core/config.py loc=L95]          │
│ NODE .require_llm_api_key() [src=src/codegraph_cli/core/config.py loc=L78]   │
│ NODE ConfigError [src=src/codegraph_cli/core/exceptions.py loc=L10]          │
╰──────────────────────────────────────────────────────────────────────────────╯
```

`openscanner path ask_command CodeGraphOrchestrator --raw`:

```text
╭────────────────── Path: ask_command -> CodeGraphOrchestrator ────────────────╮
│ Shortest path (1 hops):                                                      │
│   ask_command() --calls [EXTRACTED]--> CodeGraphOrchestrator                 │
╰──────────────────────────────────────────────────────────────────────────────╯
```

Omit `--raw` to have the configured LLM synthesize a grounded Markdown explanation from the pruned subgraph and `GRAPH_REPORT.md` inside a Rich **Explanation** panel.

## Testing

```bash
pytest
```

## Credits

- Knowledge graph generation is powered by [Graphify](https://github.com/Graphify-Labs/graphify) (`graphifyy`, Apache-2.0 / MIT) by Safi Shamsi and the Graphify contributors. Thanks for building and open-sourcing it!
