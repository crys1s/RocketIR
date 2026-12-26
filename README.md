<div align="center">

<img src="rocketir_banner.png" alt="RocketIR"/>

# RocketIR Beta

***"Ain't no thing like me, except me!"***

*Rocket, Guardians of the Galaxy (2014)*

AI agents that investigate Windows break-ins, prove what they say, and ask you before the big calls.

[![Status: beta](https://img.shields.io/badge/status-beta-orange.svg)](v2/README.md#not-tested-yet)
[![MCP](https://img.shields.io/badge/MCP-37%20tools-blue.svg)](https://modelcontextprotocol.io/)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-evidence%20index-orange.svg)](https://opensearch.org/)
[![Claude](https://img.shields.io/badge/AI-Claude-blueviolet.svg)](https://www.anthropic.com/)
[![Ollama](https://img.shields.io/badge/AI-Ollama%20(local)-green.svg)](https://ollama.com/)

</div>

> **Use it with synthetic or CTF data only.** It has never run on a real case, a real OpenSearch server or a real SIFT machine.
> See [what hasn't been tested](v2/README.md#not-tested-yet) and the [open issues in plain words](v2/issues-desc.md).

## What it does

You give it disk images, Plaso files or an OpenSearch index you already have, and describe what happened in your own words. An AI agent
searches the evidence, writes up what it finds, and brings you the decisions. You get a Word report and an Excel timeline.

```
Evidence ──► Plaso, Hayabusa, Volatility ──► OpenSearch ──► MCP server ◄── AI agent on a locked-down SIFT machine
                                                                │
                                                                └──► you: questions, approvals, the report
```

| | |
|---|---|
| **Proof for every claim** | The server attaches the original record and a log ID. A record the agent never opened is refused |
| **Fact or guess, always marked** | Each claim is labelled recorded, indicated or inferred |
| **You make the big calls** | It stops for your yes on how it started, who did it, stolen data, and ruling anything out |
| **Nothing left half done** | No final report until every question and computer has been checked |
| **Kept on a leash** | Evidence is read-only. The agent can reach only the RocketIR server and its model |
| **No surprise bill** | Every run shows its model, tokens and cost, and stops at a limit you set |
| **Your choice of model** | Claude, or a local model through Ollama so evidence stays in your lab |

## First model test

Three made-up break-ins, with the answers sealed until the end.

| | Claude Opus 5.6 | Claude Sonnet 5.6 |
|---|---|---|
| Attack facts found | 38 of 38 | 38 of 38 |
| Drafts refused for weak proof | 0 | 4 |
| Reported the planted "ignore this computer" note | 3 of 3 | 3 of 3 |

The cases were small and clean, the database was a stand-in, and the models ran outside the SIFT machine. Real evidence will be harder.

## Get started

Setup, commands and known gaps are in **[v2/README.md](v2/README.md)**.

| Where | What |
|---|---|
| [`v2/`](v2/README.md) | RocketIR Beta |
| [`v2/CHANGELOG.md`](v2/CHANGELOG.md) | What changed, and when |
| [`v2/issues.md`](v2/issues.md) | Known issues, in technical detail |
| [`README-v1.md`](README-v1.md) | The original version. Its code is in the top folder |

## Also known as Rocketeer

RocketIR, said out loud, is *Rocketeer*. The nickname comes from
["Rocketeer"](https://en.wikipedia.org/wiki/Rocketeer_(song)) by Far East Movement featuring Ryan Tedder. Call it either one.

## Credits

**Built on:** [Plaso / log2timeline](https://github.com/log2timeline/plaso), [Hayabusa](https://github.com/Yamato-Security/hayabusa),
[Volatility 3](https://github.com/volatilityfoundation/volatility3), [OpenSearch](https://opensearch.org/), the
[Model Context Protocol](https://modelcontextprotocol.io/), the [SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/),
[Claude](https://www.anthropic.com/) and [Ollama](https://ollama.com/).

**Learned from:** [Valhuntir](https://github.com/AppliedIR/Valhuntir) by AppliedIR.

**Name and quote:**

- Rocket belongs to Marvel. He was created by Bill Mantlo and Keith Giffen. The quote is from *Guardians of the Galaxy* (Marvel Studios,
  2014), directed by James Gunn, with Rocket voiced by Bradley Cooper.
- "Rocketeer" is by Far East Movement featuring Ryan Tedder, from the album *Free Wired* (Cherrytree / Interscope, 2010).

RocketIR is a fan-named, independent project. It isn't affiliated with or endorsed by Marvel, Disney, the artists or their labels.

[MIT licence](LICENSE)
